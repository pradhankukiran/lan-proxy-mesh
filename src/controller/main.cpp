#include "common/channel.hpp"
#include "common/config.hpp"
#include "common/crypto.hpp"
#include "common/log.hpp"
#include "common/net.hpp"
#include "common/protocol.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cctype>
#include <cstdint>
#include <csignal>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

using namespace std::chrono_literals;

namespace {

constexpr const char* kVersion = "0.1.0";

enum class Command {
    Run,
    ShowConfig,
    Help,
    Version,
};

struct Config {
    std::string control_host = "0.0.0.0";
    uint16_t control_port = 7000;
    std::string proxy_host = "127.0.0.1";
    uint16_t proxy_port = 8080;
    std::string secret = "dev-secret";
    std::string state_path = "mesh-controller.state";
    std::string initial_selected_worker;
    lpm::TlsOptions tls;
};

struct ProxyStream {
    uint32_t id{};
    lpm::socket_t client = lpm::invalid_socket;
    std::atomic<bool> client_closed{false};
    std::mutex mu;
    std::condition_variable cv;
    bool opened = false;
    bool closed = false;
    std::string error;
};

class Controller;

class WorkerSession : public std::enable_shared_from_this<WorkerSession> {
   public:
    WorkerSession(Controller& owner, std::unique_ptr<lpm::Channel> channel, std::string id)
        : owner_(owner), channel_(std::move(channel)), id_(std::move(id)) {}

    const std::string& id() const { return id_; }
    bool alive() const { return alive_.load(); }

    void start();
    bool send(const lpm::Frame& frame);
    void register_stream(const std::shared_ptr<ProxyStream>& stream);
    void unregister_stream(uint32_t stream_id);
    void close_all_streams(const std::string& reason);
    void close();

   private:
    void read_loop();
    std::shared_ptr<ProxyStream> find_stream(uint32_t stream_id);

    Controller& owner_;
    std::unique_ptr<lpm::Channel> channel_;
    std::string id_;
    std::atomic<bool> alive_{true};
    std::mutex send_mu_;
    std::mutex streams_mu_;
    std::map<uint32_t, std::shared_ptr<ProxyStream>> streams_;
};

std::string lower_copy(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    return value;
}

std::string trim_copy(const std::string& value) {
    size_t start = 0;
    while (start < value.size() && std::isspace(static_cast<unsigned char>(value[start]))) {
        ++start;
    }
    size_t end = value.size();
    while (end > start && std::isspace(static_cast<unsigned char>(value[end - 1]))) {
        --end;
    }
    return value.substr(start, end - start);
}

std::vector<std::string> split_lines(const std::string& value) {
    std::vector<std::string> lines;
    size_t pos = 0;
    while (pos <= value.size()) {
        size_t next = value.find("\r\n", pos);
        if (next == std::string::npos) {
            if (pos < value.size()) {
                lines.push_back(value.substr(pos));
            }
            break;
        }
        lines.push_back(value.substr(pos, next - pos));
        pos = next + 2;
    }
    return lines;
}

bool starts_with_ci(const std::string& value, const std::string& prefix) {
    if (value.size() < prefix.size()) {
        return false;
    }
    return lower_copy(value.substr(0, prefix.size())) == lower_copy(prefix);
}

bool read_http_header(lpm::socket_t client, std::string* header, std::vector<uint8_t>* leftover, std::string* error) {
    std::vector<uint8_t> buffer;
    buffer.reserve(8192);
    std::vector<uint8_t> scratch(4096);
    const std::string marker = "\r\n\r\n";

    while (buffer.size() < 64 * 1024) {
        const int got = lpm::recv_some(client, scratch.data(), scratch.size(), error);
        if (got <= 0) {
            return false;
        }
        buffer.insert(buffer.end(), scratch.begin(), scratch.begin() + got);

        auto it = std::search(buffer.begin(), buffer.end(), marker.begin(), marker.end());
        if (it != buffer.end()) {
            const size_t header_len = static_cast<size_t>((it - buffer.begin()) + marker.size());
            *header = std::string(buffer.begin(), buffer.begin() + static_cast<long>(header_len));
            leftover->assign(buffer.begin() + static_cast<long>(header_len), buffer.end());
            return true;
        }
    }

    if (error) {
        *error = "HTTP header exceeded 64 KiB";
    }
    return false;
}

struct ParsedProxyRequest {
    bool ok = false;
    bool is_connect = false;
    std::string host;
    uint16_t port = 0;
    std::vector<uint8_t> initial_data;
    std::string error;
};

std::string find_host_header(const std::vector<std::string>& lines) {
    for (const auto& line : lines) {
        if (starts_with_ci(line, "host:")) {
            return trim_copy(line.substr(5));
        }
    }
    return {};
}

ParsedProxyRequest parse_proxy_request(const std::string& raw_header, const std::vector<uint8_t>& leftover) {
    ParsedProxyRequest parsed;
    const auto lines = split_lines(raw_header.substr(0, raw_header.size() >= 4 ? raw_header.size() - 4 : raw_header.size()));
    if (lines.empty()) {
        parsed.error = "empty request";
        return parsed;
    }

    std::istringstream first_line(lines[0]);
    std::string method;
    std::string target;
    std::string version;
    first_line >> method >> target >> version;
    if (method.empty() || target.empty() || version.empty()) {
        parsed.error = "invalid request line";
        return parsed;
    }

    if (lower_copy(method) == "connect") {
        const auto endpoint = lpm::parse_host_port(target, 443);
        if (!endpoint) {
            parsed.error = "invalid CONNECT target";
            return parsed;
        }
        parsed.ok = true;
        parsed.is_connect = true;
        parsed.host = endpoint->first;
        parsed.port = endpoint->second;
        return parsed;
    }

    std::string path = target;
    bool absolute_http = false;
    if (starts_with_ci(target, "http://")) {
        absolute_http = true;
        const std::string rest = target.substr(7);
        const size_t slash = rest.find('/');
        const std::string host_port = slash == std::string::npos ? rest : rest.substr(0, slash);
        path = slash == std::string::npos ? "/" : rest.substr(slash);
        const auto endpoint = lpm::parse_host_port(host_port, 80);
        if (!endpoint) {
            parsed.error = "invalid http URL";
            return parsed;
        }
        parsed.host = endpoint->first;
        parsed.port = endpoint->second;
    } else if (starts_with_ci(target, "https://")) {
        parsed.error = "HTTPS proxying must use CONNECT";
        return parsed;
    } else {
        const auto host_header = find_host_header(lines);
        const auto endpoint = lpm::parse_host_port(host_header, 80);
        if (!endpoint) {
            parsed.error = "missing or invalid Host header";
            return parsed;
        }
        parsed.host = endpoint->first;
        parsed.port = endpoint->second;
    }

    std::ostringstream rewritten;
    rewritten << method << " " << path << " " << version << "\r\n";

    bool saw_host = false;
    for (size_t i = 1; i < lines.size(); ++i) {
        if (lines[i].empty()) {
            continue;
        }
        if (starts_with_ci(lines[i], "proxy-connection:")) {
            continue;
        }
        if (starts_with_ci(lines[i], "host:")) {
            saw_host = true;
            if (absolute_http) {
                rewritten << "Host: " << lpm::endpoint_to_string(parsed.host, parsed.port) << "\r\n";
            } else {
                rewritten << lines[i] << "\r\n";
            }
            continue;
        }
        rewritten << lines[i] << "\r\n";
    }
    if (!saw_host) {
        rewritten << "Host: " << lpm::endpoint_to_string(parsed.host, parsed.port) << "\r\n";
    }
    rewritten << "\r\n";

    const auto header_text = rewritten.str();
    parsed.initial_data.assign(header_text.begin(), header_text.end());
    parsed.initial_data.insert(parsed.initial_data.end(), leftover.begin(), leftover.end());
    parsed.ok = true;
    return parsed;
}

void send_http_error(lpm::socket_t client, int code, const std::string& reason) {
    std::ostringstream body;
    body << code << " " << reason << "\n";
    const std::string body_text = body.str();
    std::ostringstream response;
    response << "HTTP/1.1 " << code << " " << reason << "\r\n";
    response << "Connection: close\r\n";
    response << "Content-Type: text/plain\r\n";
    response << "Content-Length: " << body_text.size() << "\r\n\r\n";
    response << body_text;
    const auto text = response.str();
    std::string ignored;
    lpm::send_all(client, reinterpret_cast<const uint8_t*>(text.data()), text.size(), &ignored);
}

void close_proxy_client(const std::shared_ptr<ProxyStream>& stream) {
    if (!stream->client_closed.exchange(true)) {
        lpm::shutdown_socket(stream->client);
        lpm::close_socket(stream->client);
    }
}

std::string make_open_payload(const std::string& host, uint16_t port) {
    return host + "\n" + std::to_string(port);
}

bool parse_hello(const std::string& payload, std::string* id) {
    *id = trim_copy(payload);
    return !id->empty();
}

class Controller {
   public:
    explicit Controller(Config config) : config_(std::move(config)) {}

    bool start();
    void command_loop();
    void request_stop();
    std::shared_ptr<WorkerSession> select_worker();
    void remove_worker(const std::string& id);

   private:
    void control_accept_loop();
    void proxy_accept_loop();
    void handle_proxy_client(lpm::socket_t client, std::string peer);
    void print_nodes();
    void set_selected_worker(const std::string& id);
    void load_selected_worker();
    void save_selected_worker(const std::string& id);

    Config config_;
    std::atomic<bool> running_{true};
    lpm::socket_t control_listener_ = lpm::invalid_socket;
    lpm::socket_t proxy_listener_ = lpm::invalid_socket;
    std::mutex workers_mu_;
    std::map<std::string, std::shared_ptr<WorkerSession>> workers_;
    std::string selected_worker_;
    std::atomic<uint32_t> next_stream_id_{1};
};

std::atomic<bool> g_stop_requested{false};

void handle_signal(int) {
    g_stop_requested.store(true);
}

void install_signal_handlers() {
    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);
}

void WorkerSession::start() {
    std::thread([self = shared_from_this()] { self->read_loop(); }).detach();
}

bool WorkerSession::send(const lpm::Frame& frame) {
    std::string error;
    std::lock_guard<std::mutex> lock(send_mu_);
    if (!alive_.load()) {
        return false;
    }
    if (!channel_->send_frame(frame, &error)) {
        lpm::log_error("controller", "worker_send_failed", {{"worker", id_}, {"error", error}});
        alive_.store(false);
        return false;
    }
    return true;
}

void WorkerSession::register_stream(const std::shared_ptr<ProxyStream>& stream) {
    std::lock_guard<std::mutex> lock(streams_mu_);
    streams_[stream->id] = stream;
}

void WorkerSession::unregister_stream(uint32_t stream_id) {
    std::lock_guard<std::mutex> lock(streams_mu_);
    streams_.erase(stream_id);
}

std::shared_ptr<ProxyStream> WorkerSession::find_stream(uint32_t stream_id) {
    std::lock_guard<std::mutex> lock(streams_mu_);
    auto it = streams_.find(stream_id);
    if (it == streams_.end()) {
        return {};
    }
    return it->second;
}

void WorkerSession::close_all_streams(const std::string& reason) {
    std::map<uint32_t, std::shared_ptr<ProxyStream>> copy;
    {
        std::lock_guard<std::mutex> lock(streams_mu_);
        copy = streams_;
        streams_.clear();
    }

    for (auto& [_, stream] : copy) {
        {
            std::lock_guard<std::mutex> lock(stream->mu);
            stream->error = reason;
            stream->closed = true;
        }
        stream->cv.notify_all();
        close_proxy_client(stream);
    }
}

void WorkerSession::close() {
    const bool was_alive = alive_.exchange(false);
    if (was_alive) {
        channel_->shutdown();
        channel_->close();
    }
}

void WorkerSession::read_loop() {
    while (alive_.load()) {
        std::string error;
        auto frame = channel_->recv_frame(&error);
        if (!frame) {
            if (alive_.load()) {
                lpm::log_warn("controller", "worker_disconnected", {{"worker", id_}, {"error", error}});
            }
            break;
        }

        if (frame->type == lpm::FrameType::Heartbeat) {
            continue;
        }

        auto stream = find_stream(frame->stream_id);
        if (!stream) {
            continue;
        }

        if (frame->type == lpm::FrameType::OpenOk) {
            {
                std::lock_guard<std::mutex> lock(stream->mu);
                stream->opened = true;
            }
            stream->cv.notify_all();
            continue;
        }

        if (frame->type == lpm::FrameType::Error) {
            bool close_client = false;
            {
                std::lock_guard<std::mutex> lock(stream->mu);
                stream->error = lpm::payload_text(frame->payload);
                close_client = stream->opened;
                stream->closed = true;
            }
            stream->cv.notify_all();
            if (close_client) {
                close_proxy_client(stream);
            }
            continue;
        }

        if (frame->type == lpm::FrameType::Data) {
            std::string send_error;
            if (!lpm::send_all(stream->client, frame->payload.data(), frame->payload.size(), &send_error)) {
                send({lpm::FrameType::Close, frame->stream_id, {}});
                unregister_stream(frame->stream_id);
                close_proxy_client(stream);
            }
            continue;
        }

        if (frame->type == lpm::FrameType::Close) {
            {
                std::lock_guard<std::mutex> lock(stream->mu);
                stream->closed = true;
            }
            stream->cv.notify_all();
            unregister_stream(frame->stream_id);
            close_proxy_client(stream);
        }
    }

    alive_.store(false);
    close_all_streams("worker disconnected");
    owner_.remove_worker(id_);
}

bool Controller::start() {
    load_selected_worker();

    std::string error;
    control_listener_ = lpm::listen_tcp(config_.control_host, config_.control_port, 128, &error);
    if (!lpm::socket_valid(control_listener_)) {
        lpm::log_error("controller", "control_listen_failed", {{"error", error}});
        return false;
    }

    proxy_listener_ = lpm::listen_tcp(config_.proxy_host, config_.proxy_port, 128, &error);
    if (!lpm::socket_valid(proxy_listener_)) {
        lpm::log_error("controller", "proxy_listen_failed", {{"error", error}});
        return false;
    }

    lpm::log_info("controller", "control_listening", {{"endpoint", lpm::endpoint_to_string(config_.control_host, config_.control_port)}});
    lpm::log_info("controller", "proxy_listening", {{"endpoint", lpm::endpoint_to_string(config_.proxy_host, config_.proxy_port)}});
    if (config_.tls.enabled) {
        lpm::log_info("controller", "tls_enabled", {{"cert", config_.tls.cert_path}});
    }

    std::thread([this] { control_accept_loop(); }).detach();
    std::thread([this] { proxy_accept_loop(); }).detach();
    return true;
}

void Controller::control_accept_loop() {
    while (running_.load()) {
        std::string peer;
        std::string error;
        auto sock = lpm::accept_tcp(control_listener_, &peer, &error);
        if (!lpm::socket_valid(sock)) {
            if (running_.load()) {
                lpm::log_error("controller", "worker_accept_failed", {{"error", error}});
            }
            continue;
        }

        auto channel = lpm::Channel::server(sock, config_.tls, &error);
        if (!channel) {
            lpm::log_warn("controller", "worker_tls_failed", {{"peer", peer}, {"error", error}});
            continue;
        }

        auto hello = channel->recv_frame(&error);
        std::string node_id;
        if (!hello || hello->type != lpm::FrameType::Hello ||
            !parse_hello(lpm::payload_text(hello->payload), &node_id)) {
            lpm::log_warn("controller", "worker_rejected", {{"peer", peer}});
            channel->close();
            continue;
        }

        const auto nonce = lpm::random_hex(32, &error);
        if (nonce.empty() ||
            !channel->send_frame({lpm::FrameType::AuthChallenge, lpm::kControlStream, lpm::text_payload(nonce)}, &error)) {
            lpm::log_warn("controller", "auth_challenge_failed", {{"peer", peer}, {"error", error}});
            channel->close();
            continue;
        }

        auto auth = channel->recv_frame(&error);
        const auto expected = lpm::hmac_sha256_hex(config_.secret, node_id + "\n" + nonce);
        if (!auth || auth->type != lpm::FrameType::AuthResponse ||
            !lpm::constant_time_equals(lpm::payload_text(auth->payload), expected)) {
            lpm::log_warn("controller", "worker_auth_failed", {{"peer", peer}, {"worker", node_id}});
            channel->close();
            continue;
        }

        auto worker = std::make_shared<WorkerSession>(*this, std::move(channel), node_id);
        {
            std::lock_guard<std::mutex> lock(workers_mu_);
            auto existing = workers_.find(node_id);
            if (existing != workers_.end()) {
                existing->second->close();
                workers_.erase(existing);
            }
            workers_[node_id] = worker;
            if (selected_worker_.empty()) {
                selected_worker_ = node_id;
                save_selected_worker(node_id);
            }
        }

        worker->send({lpm::FrameType::HelloOk, lpm::kControlStream, lpm::text_payload("ok")});
        lpm::log_info("controller", "worker_online", {{"worker", node_id}, {"peer", peer}});
        worker->start();
    }
}

void Controller::proxy_accept_loop() {
    while (running_.load()) {
        std::string peer;
        std::string error;
        auto client = lpm::accept_tcp(proxy_listener_, &peer, &error);
        if (!lpm::socket_valid(client)) {
            if (running_.load()) {
                lpm::log_error("controller", "proxy_accept_failed", {{"error", error}});
            }
            continue;
        }
        std::thread([this, client, peer] { handle_proxy_client(client, peer); }).detach();
    }
}

std::shared_ptr<WorkerSession> Controller::select_worker() {
    std::lock_guard<std::mutex> lock(workers_mu_);
    if (!selected_worker_.empty()) {
        auto it = workers_.find(selected_worker_);
        if (it != workers_.end() && it->second->alive()) {
            return it->second;
        }
        return {};
    }
    for (auto& [_, worker] : workers_) {
        if (worker->alive()) {
            selected_worker_ = worker->id();
            return worker;
        }
    }
    return {};
}

void Controller::remove_worker(const std::string& id) {
    std::lock_guard<std::mutex> lock(workers_mu_);
    auto it = workers_.find(id);
    if (it != workers_.end()) {
        workers_.erase(it);
    }
    if (selected_worker_ == id) {
        selected_worker_.clear();
        if (!workers_.empty()) {
            selected_worker_ = workers_.begin()->first;
        }
    }
}

void Controller::request_stop() {
    const bool was_running = running_.exchange(false);
    if (!was_running) {
        return;
    }

    lpm::shutdown_socket(control_listener_);
    lpm::shutdown_socket(proxy_listener_);
    lpm::close_socket(control_listener_);
    lpm::close_socket(proxy_listener_);

    std::map<std::string, std::shared_ptr<WorkerSession>> workers;
    {
        std::lock_guard<std::mutex> lock(workers_mu_);
        workers.swap(workers_);
        selected_worker_.clear();
    }

    for (auto& [_, worker] : workers) {
        worker->close();
        worker->close_all_streams("controller shutting down");
    }
}

void Controller::handle_proxy_client(lpm::socket_t client, std::string peer) {
    std::string header;
    std::vector<uint8_t> leftover;
    std::string error;
    if (!read_http_header(client, &header, &leftover, &error)) {
        lpm::close_socket(client);
        return;
    }

    auto request = parse_proxy_request(header, leftover);
    if (!request.ok) {
        send_http_error(client, 400, request.error);
        lpm::close_socket(client);
        return;
    }

    auto worker = select_worker();
    if (!worker) {
        send_http_error(client, 503, "no worker online");
        lpm::close_socket(client);
        return;
    }

    const uint32_t stream_id = next_stream_id_.fetch_add(1);
    auto stream = std::make_shared<ProxyStream>();
    stream->id = stream_id;
    stream->client = client;
    worker->register_stream(stream);

    lpm::log_info(
        "controller",
        "stream_open",
        {{"peer", peer},
         {"stream", std::to_string(stream_id)},
         {"worker", worker->id()},
         {"target", lpm::endpoint_to_string(request.host, request.port)}});

    if (!worker->send({lpm::FrameType::Open, stream_id, lpm::text_payload(make_open_payload(request.host, request.port))})) {
        worker->unregister_stream(stream_id);
        send_http_error(client, 502, "worker send failed");
        close_proxy_client(stream);
        return;
    }

    {
        std::unique_lock<std::mutex> lock(stream->mu);
        const bool ready = stream->cv.wait_for(lock, 10s, [&] {
            return stream->opened || !stream->error.empty() || stream->closed;
        });
        if (!ready || !stream->error.empty() || !stream->opened) {
            const std::string reason = stream->error.empty() ? "worker open timeout" : stream->error;
            worker->unregister_stream(stream_id);
            send_http_error(client, 502, reason);
            close_proxy_client(stream);
            return;
        }
    }

    if (request.is_connect) {
        const std::string ok = "HTTP/1.1 200 Connection Established\r\n\r\n";
        if (!lpm::send_all(client, reinterpret_cast<const uint8_t*>(ok.data()), ok.size(), &error)) {
            worker->send({lpm::FrameType::Close, stream_id, {}});
            worker->unregister_stream(stream_id);
            close_proxy_client(stream);
            return;
        }
    } else if (!request.initial_data.empty()) {
        if (!worker->send({lpm::FrameType::Data, stream_id, request.initial_data})) {
            worker->unregister_stream(stream_id);
            close_proxy_client(stream);
            return;
        }
    }

    std::vector<uint8_t> buffer(32 * 1024);
    while (true) {
        const int got = lpm::recv_some(client, buffer.data(), buffer.size(), &error);
        if (got <= 0) {
            break;
        }
        std::vector<uint8_t> data(buffer.begin(), buffer.begin() + got);
        if (!worker->send({lpm::FrameType::Data, stream_id, std::move(data)})) {
            break;
        }
    }

    worker->send({lpm::FrameType::Close, stream_id, {}});
    worker->unregister_stream(stream_id);
    close_proxy_client(stream);
}

void Controller::print_nodes() {
    std::lock_guard<std::mutex> lock(workers_mu_);
    if (workers_.empty()) {
        std::cout << "no workers online\n";
        return;
    }
    for (const auto& [id, worker] : workers_) {
        const char* selected = id == selected_worker_ ? "*" : " ";
        std::cout << selected << " " << id << " " << (worker->alive() ? "online" : "offline") << "\n";
    }
}

void Controller::set_selected_worker(const std::string& id) {
    std::lock_guard<std::mutex> lock(workers_mu_);
    if (workers_.find(id) == workers_.end()) {
        std::cout << "unknown worker: " << id << "\n";
        return;
    }
    selected_worker_ = id;
    save_selected_worker(id);
    std::cout << "selected worker: " << selected_worker_ << "\n";
}

void Controller::load_selected_worker() {
    selected_worker_ = config_.initial_selected_worker;

    lpm::ConfigFile state;
    std::string error;
    if (!lpm::load_config_file(config_.state_path, &state, &error)) {
        return;
    }

    if (const auto saved = lpm::config_get(state, "selected_worker"); !saved.empty()) {
        selected_worker_ = saved;
        lpm::log_info("controller", "selection_restored", {{"worker", selected_worker_}, {"state", config_.state_path}});
    }
}

void Controller::save_selected_worker(const std::string& id) {
    if (config_.state_path.empty()) {
        return;
    }

    std::ofstream state(config_.state_path, std::ios::trunc);
    if (!state) {
        lpm::log_warn("controller", "selection_save_failed", {{"state", config_.state_path}});
        return;
    }
    state << "selected_worker=" << id << "\n";
}

void Controller::command_loop() {
    std::cout << "commands: help, nodes, use <worker>, status, quit\n";
    std::string line;
    while (running_.load()) {
        std::cout << "mesh> " << std::flush;
        if (!std::getline(std::cin, line)) {
            while (running_.load()) {
                std::this_thread::sleep_for(1s);
            }
            break;
        }

        std::istringstream input(trim_copy(line));
        std::string command;
        input >> command;
        if (command.empty()) {
            continue;
        }
        if (command == "help") {
            std::cout << "help            show commands\n";
            std::cout << "nodes           list connected workers\n";
            std::cout << "use <worker>    select active worker\n";
            std::cout << "status          show selected worker and listeners\n";
            std::cout << "quit            stop controller\n";
        } else if (command == "nodes") {
            print_nodes();
        } else if (command == "use") {
            std::string id;
            input >> id;
            if (id.empty()) {
                std::cout << "usage: use <worker>\n";
            } else {
                set_selected_worker(id);
            }
        } else if (command == "status") {
            std::lock_guard<std::mutex> lock(workers_mu_);
            std::cout << "control: " << lpm::endpoint_to_string(config_.control_host, config_.control_port) << "\n";
            std::cout << "proxy:   " << lpm::endpoint_to_string(config_.proxy_host, config_.proxy_port) << "\n";
            std::cout << "active:  " << (selected_worker_.empty() ? "(none)" : selected_worker_) << "\n";
            std::cout << "state:   " << (config_.state_path.empty() ? "(disabled)" : config_.state_path) << "\n";
        } else if (command == "quit" || command == "exit") {
            request_stop();
            break;
        } else {
            std::cout << "unknown command: " << command << "\n";
        }
    }
}

void print_usage() {
    std::cout << "usage:\n";
    std::cout << "  mesh-controller run [options]\n";
    std::cout << "  mesh-controller show-config [options]\n";
    std::cout << "  mesh-controller version\n\n";
    std::cout << "options:\n";
    std::cout << "  --config path\n";
    std::cout << "  --control host:port\n";
    std::cout << "  --proxy host:port\n";
    std::cout << "  --secret secret\n";
    std::cout << "  --token token    legacy alias for --secret\n";
    std::cout << "  --state path\n";
    std::cout << "  --selected worker\n\n";
    std::cout << "  --tls-cert path\n";
    std::cout << "  --tls-key path\n\n";
    std::cout << "default control: 0.0.0.0:7000\n";
    std::cout << "default proxy:   127.0.0.1:8080\n";
}

Command detect_command(int argc, char** argv, int* first_option) {
    *first_option = 1;
    if (argc < 2) {
        return Command::Run;
    }

    const std::string arg = argv[1];
    if (arg == "run") {
        *first_option = 2;
        return Command::Run;
    }
    if (arg == "show-config") {
        *first_option = 2;
        return Command::ShowConfig;
    }
    if (arg == "version" || arg == "--version") {
        *first_option = 2;
        return Command::Version;
    }
    if (arg == "help" || arg == "--help" || arg == "-h") {
        *first_option = 2;
        return Command::Help;
    }
    return Command::Run;
}

void print_resolved_config(const Config& config) {
    std::cout << "control=" << lpm::endpoint_to_string(config.control_host, config.control_port) << "\n";
    std::cout << "proxy=" << lpm::endpoint_to_string(config.proxy_host, config.proxy_port) << "\n";
    std::cout << "secret=(set)\n";
    std::cout << "state=" << config.state_path << "\n";
    std::cout << "tls=" << (config.tls.enabled ? "true" : "false") << "\n";
    if (config.tls.enabled) {
        std::cout << "tls_cert=" << config.tls.cert_path << "\n";
        std::cout << "tls_key=" << config.tls.key_path << "\n";
    }
    if (!config.initial_selected_worker.empty()) {
        std::cout << "selected_worker=" << config.initial_selected_worker << "\n";
    }
}

bool apply_controller_config(const lpm::ConfigFile& file, Config* config) {
    if (const auto value = lpm::config_get(file, "control"); !value.empty()) {
        const auto endpoint = lpm::parse_host_port(value);
        if (!endpoint) {
            std::cerr << "invalid config control endpoint\n";
            return false;
        }
        config->control_host = endpoint->first;
        config->control_port = endpoint->second;
    }

    if (const auto value = lpm::config_get(file, "proxy"); !value.empty()) {
        const auto endpoint = lpm::parse_host_port(value);
        if (!endpoint) {
            std::cerr << "invalid config proxy endpoint\n";
            return false;
        }
        config->proxy_host = endpoint->first;
        config->proxy_port = endpoint->second;
    }

    if (const auto value = lpm::config_get(file, "secret"); !value.empty()) {
        config->secret = value;
    } else if (const auto legacy = lpm::config_get(file, "token"); !legacy.empty()) {
        config->secret = legacy;
    }

    if (const auto value = lpm::config_get(file, "state"); !value.empty()) {
        config->state_path = value;
    }

    if (const auto value = lpm::config_get(file, "selected_worker"); !value.empty()) {
        config->initial_selected_worker = value;
    }

    if (const auto value = lpm::config_get(file, "tls_cert"); !value.empty()) {
        config->tls.cert_path = value;
        config->tls.enabled = true;
    }

    if (const auto value = lpm::config_get(file, "tls_key"); !value.empty()) {
        config->tls.key_path = value;
        config->tls.enabled = true;
    }

    return true;
}

bool load_config_arg(int argc, char** argv, int first_option, Config* config) {
    for (int i = first_option; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--config") {
            if (i + 1 >= argc) {
                std::cerr << "missing value for --config\n";
                return false;
            }
            lpm::ConfigFile file;
            std::string error;
            if (!lpm::load_config_file(argv[i + 1], &file, &error)) {
                std::cerr << error << "\n";
                return false;
            }
            return apply_controller_config(file, config);
        }
    }
    return true;
}

bool parse_args(int argc, char** argv, Config* config) {
    int first_option = 1;
    (void)detect_command(argc, argv, &first_option);
    if (!load_config_arg(argc, argv, first_option, config)) {
        return false;
    }

    for (int i = first_option; i < argc; ++i) {
        const std::string arg = argv[i];
        auto require_value = [&](const std::string& name) -> std::string {
            if (i + 1 >= argc) {
                std::cerr << "missing value for " << name << "\n";
                return {};
            }
            return argv[++i];
        };

        if (arg == "--help" || arg == "-h") {
            print_usage();
            return false;
        }
        if (arg == "--config") {
            (void)require_value(arg);
        } else if (arg == "--control") {
            const auto endpoint = lpm::parse_host_port(require_value(arg));
            if (!endpoint) {
                std::cerr << "invalid --control endpoint\n";
                return false;
            }
            config->control_host = endpoint->first;
            config->control_port = endpoint->second;
        } else if (arg == "--proxy") {
            const auto endpoint = lpm::parse_host_port(require_value(arg));
            if (!endpoint) {
                std::cerr << "invalid --proxy endpoint\n";
                return false;
            }
            config->proxy_host = endpoint->first;
            config->proxy_port = endpoint->second;
        } else if (arg == "--secret" || arg == "--token") {
            config->secret = require_value(arg);
            if (config->secret.empty()) {
                std::cerr << arg << " cannot be empty\n";
                return false;
            }
        } else if (arg == "--state") {
            config->state_path = require_value(arg);
        } else if (arg == "--selected") {
            config->initial_selected_worker = require_value(arg);
            if (config->initial_selected_worker.empty()) {
                std::cerr << "--selected cannot be empty\n";
                return false;
            }
        } else if (arg == "--tls-cert") {
            config->tls.cert_path = require_value(arg);
            config->tls.enabled = true;
        } else if (arg == "--tls-key") {
            config->tls.key_path = require_value(arg);
            config->tls.enabled = true;
        } else {
            std::cerr << "unknown argument: " << arg << "\n";
            print_usage();
            return false;
        }
    }
    if (config->tls.enabled && (config->tls.cert_path.empty() || config->tls.key_path.empty())) {
        std::cerr << "TLS requires both --tls-cert and --tls-key\n";
        return false;
    }
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    install_signal_handlers();

    int first_option = 1;
    const Command command = detect_command(argc, argv, &first_option);
    if (command == Command::Help) {
        print_usage();
        return 0;
    }
    if (command == Command::Version) {
        std::cout << "mesh-controller " << kVersion << "\n";
        return 0;
    }

    Config config;
    if (!parse_args(argc, argv, &config)) {
        return 1;
    }

    if (command == Command::ShowConfig) {
        print_resolved_config(config);
        return 0;
    }

    std::string error;
    if (!lpm::net_init(&error)) {
        std::cerr << error << "\n";
        return 1;
    }

    Controller controller(config);
    if (!controller.start()) {
        lpm::net_cleanup();
        return 1;
    }

    std::thread signal_watcher([&controller] {
        while (!g_stop_requested.load()) {
            std::this_thread::sleep_for(100ms);
        }
        controller.request_stop();
    });

    controller.command_loop();
    controller.request_stop();
    g_stop_requested.store(true);
    if (signal_watcher.joinable()) {
        signal_watcher.join();
    }
    lpm::net_cleanup();
    return 0;
}
