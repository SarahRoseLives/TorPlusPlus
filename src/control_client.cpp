#include <torpp/control_client.hpp>

#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <random>
#include <sstream>

#include "detail.hpp"

namespace torpp {

namespace {

constexpr int kAsyncStatus = 650;

std::string first_token(std::string_view value) {
    const std::size_t space = value.find(' ');
    return std::string(value.substr(0, space));
}

std::vector<std::string> meaningful_lines(const ControlReply& reply) {
    std::vector<std::string> lines = reply.data;
    if (!reply.reply.empty() && reply.reply != "OK") {
        lines.push_back(reply.reply);
    }
    return lines;
}

std::optional<std::string> parse_protocol_info_field(std::string_view line, std::string_view key) {
    const std::string key_prefix = std::string(key) + '=';
    const std::size_t pos = line.find(key_prefix);
    if (pos == std::string_view::npos) {
        return std::nullopt;
    }
    std::size_t cursor = pos + key_prefix.size();
    if (cursor < line.size() && line[cursor] == '"') {
        ++cursor;
        std::string value;
        bool escaped = false;
        for (; cursor < line.size(); ++cursor) {
            const char ch = line[cursor];
            if (escaped) {
                value.push_back(ch);
                escaped = false;
                continue;
            }
            if (ch == '\\') {
                escaped = true;
                continue;
            }
            if (ch == '"') {
                return value;
            }
            value.push_back(ch);
        }
        return value;
    }
    const std::size_t end = line.find(' ', cursor);
    return std::string(line.substr(cursor, end - cursor));
}

std::vector<std::uint8_t> hmac_sha256(std::string_view key, const std::vector<std::uint8_t>& message) {
    unsigned int digest_length = 0;
    unsigned char digest[EVP_MAX_MD_SIZE];
    if (HMAC(EVP_sha256(),
             key.data(),
             static_cast<int>(key.size()),
             message.data(),
             static_cast<int>(message.size()),
             digest,
             &digest_length) == nullptr) {
        throw Error("HMAC-SHA256 failed");
    }
    return std::vector<std::uint8_t>(digest, digest + digest_length);
}

}  // namespace

bool ProtocolInfo::has_auth_method(std::string_view method) const {
    return std::find(auth_methods.begin(), auth_methods.end(), method) != auth_methods.end();
}

ControlClient::ControlClient() : timeout_(std::chrono::seconds(10)) {}

ControlClient::ControlClient(std::chrono::milliseconds timeout) : timeout_(timeout) {}

ControlClient::ControlClient(int socket_fd, std::chrono::milliseconds timeout)
    : socket_fd_(socket_fd), timeout_(timeout) {}

ControlClient::~ControlClient() {
    close();
}

ControlClient::ControlClient(ControlClient&& other) noexcept {
    *this = std::move(other);
}

ControlClient& ControlClient::operator=(ControlClient&& other) noexcept {
    if (this == &other) {
        return *this;
    }
    close();
    std::scoped_lock lock(mutex_, other.mutex_);
    socket_fd_ = std::exchange(other.socket_fd_, -1);
    authenticated_ = other.authenticated_;
    timeout_ = other.timeout_;
    protocol_info_cache_ = std::move(other.protocol_info_cache_);
    read_buffer_ = std::move(other.read_buffer_);
    pending_events_ = std::move(other.pending_events_);
    return *this;
}

ControlClient ControlClient::connect_tcp(const std::string& host, std::uint16_t port, std::chrono::milliseconds timeout) {
    return ControlClient(detail::connect_tcp_socket(host, port, timeout), timeout);
}

bool ControlClient::connected() const noexcept {
    return socket_fd_ >= 0;
}

bool ControlClient::authenticated() const noexcept {
    return authenticated_;
}

void ControlClient::close() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (socket_fd_ >= 0) {
        detail::close_fd(socket_fd_);
        socket_fd_ = -1;
    }
    authenticated_ = false;
    protocol_info_cache_.reset();
    read_buffer_.clear();
    pending_events_.clear();
}

void ControlClient::set_timeout(std::chrono::milliseconds timeout) noexcept {
    timeout_ = timeout;
}

std::chrono::milliseconds ControlClient::timeout() const noexcept {
    return timeout_;
}

void ControlClient::write_command_locked(const std::string& command) {
    if (socket_fd_ < 0) {
        throw Error("control socket is not connected");
    }
    detail::write_all(socket_fd_, command + "\r\n");
}

ControlReply ControlClient::read_reply_locked(std::chrono::milliseconds timeout) {
    ControlReply reply;
    while (true) {
        const std::string line = detail::read_line(socket_fd_, read_buffer_, timeout);
        if (line.size() < 4) {
            throw Error("malformed control reply line");
        }
        int status = 0;
        const auto [ptr, ec] = std::from_chars(line.data(), line.data() + 3, status);
        if (ec != std::errc() || ptr != line.data() + 3) {
            throw Error("invalid control reply status");
        }
        if (reply.status == 0) {
            reply.status = status;
        } else if (reply.status != status) {
            throw Error("mixed status codes in control reply");
        }

        const char separator = line[3];
        const std::string text = line.substr(4);
        reply.raw_lines.push_back(line);

        if (separator == ' ') {
            reply.reply = text;
            return reply;
        }
        if (separator == '-') {
            reply.data.push_back(text);
            continue;
        }
        if (separator == '+') {
            std::vector<std::string> body_lines;
            while (true) {
                std::string dot_line = detail::read_line(socket_fd_, read_buffer_, timeout);
                if (dot_line == ".") {
                    break;
                }
                if (!dot_line.empty() && dot_line.front() == '.') {
                    dot_line.erase(dot_line.begin());
                }
                body_lines.push_back(dot_line);
            }
            if (body_lines.empty()) {
                reply.data.push_back(text);
            } else {
                reply.data.push_back(text + "\n" + detail::join(body_lines, "\n"));
            }
            continue;
        }
        throw Error("invalid control reply separator");
    }
}

AsyncEvent ControlClient::make_event(const ControlReply& reply) const {
    const std::vector<std::string> lines = meaningful_lines(reply);
    const std::string source = lines.empty() ? std::string() : lines.front();
    return AsyncEvent{first_token(source), reply};
}

ControlReply ControlClient::send_command(const std::string& command) {
    std::lock_guard<std::mutex> lock(mutex_);
    write_command_locked(command);
    while (true) {
        ControlReply reply = read_reply_locked(timeout_);
        if (reply.async()) {
            pending_events_.push_back(make_event(reply));
            continue;
        }
        if (!reply.ok()) {
            throw Error("Tor control error " + std::to_string(reply.status) + ": " + reply.reply);
        }
        return reply;
    }
}

ProtocolInfo ControlClient::protocol_info() {
    if (protocol_info_cache_) {
        return *protocol_info_cache_;
    }

    const ControlReply reply = send_command("PROTOCOLINFO");
    ProtocolInfo info;
    for (const std::string& line : meaningful_lines(reply)) {
        if (line.rfind("AUTH ", 0) == 0) {
            if (const auto methods = parse_protocol_info_field(line, "METHODS")) {
                info.auth_methods = detail::split(*methods, ',');
            }
            if (const auto cookie_file = parse_protocol_info_field(line, "COOKIEFILE")) {
                info.cookie_file = std::filesystem::path(*cookie_file);
            }
        } else if (line.rfind("VERSION ", 0) == 0) {
            if (const auto version = parse_protocol_info_field(line, "Tor")) {
                info.tor_version = *version;
            }
        }
    }

    protocol_info_cache_ = info;
    return info;
}

void ControlClient::authenticate_null() {
    send_command("AUTHENTICATE");
    authenticated_ = true;
}

void ControlClient::authenticate_password(const std::string& password) {
    if (password.empty()) {
        throw Error("password authentication requires a password");
    }
    send_command("AUTHENTICATE " + detail::hex_encode(password));
    authenticated_ = true;
}

void ControlClient::authenticate_cookie(const std::filesystem::path& cookie_file) {
    const std::vector<std::uint8_t> cookie = detail::read_binary_file(cookie_file);
    if (cookie.empty()) {
        throw Error("cookie file is empty");
    }
    send_command("AUTHENTICATE " + detail::hex_encode(cookie));
    authenticated_ = true;
}

void ControlClient::authenticate(const std::string& password) {
    if (authenticated_) {
        return;
    }
    const ProtocolInfo info = protocol_info();
    if (info.has_auth_method("NULL")) {
        authenticate_null();
        return;
    }
    if (info.has_auth_method("COOKIE") && info.cookie_file) {
        authenticate_cookie(*info.cookie_file);
        return;
    }
    if (info.has_auth_method("SAFECOOKIE") && info.cookie_file) {
        const std::vector<std::uint8_t> cookie = detail::read_binary_file(*info.cookie_file);
        if (cookie.size() != 32) {
            throw Error("unexpected SAFECOOKIE cookie length");
        }

        std::array<std::uint8_t, 32> client_nonce{};
        std::random_device random;
        for (std::uint8_t& byte : client_nonce) {
            byte = static_cast<std::uint8_t>(random());
        }

        const std::string challenge_command =
            "AUTHCHALLENGE SAFECOOKIE " +
            detail::hex_encode(std::vector<std::uint8_t>(client_nonce.begin(), client_nonce.end()));
        const ControlReply challenge = send_command(challenge_command);

        const std::vector<std::string> lines = meaningful_lines(challenge);
        if (lines.empty() || lines.front().rfind("AUTHCHALLENGE ", 0) != 0) {
            throw Error("unexpected AUTHCHALLENGE response");
        }

        const std::string response_body = lines.front().substr(std::string("AUTHCHALLENGE ").size());
        const auto tokens = detail::split(response_body, ' ');
        std::optional<std::string> server_hash_hex;
        std::optional<std::string> server_nonce_hex;
        for (const std::string& token : tokens) {
            const auto [key, value] = detail::split_key_value(token);
            if (!value) {
                continue;
            }
            if (key == "SERVERHASH") {
                server_hash_hex = *value;
            } else if (key == "SERVERNONCE") {
                server_nonce_hex = *value;
            }
        }
        if (!server_hash_hex || !server_nonce_hex) {
            throw Error("SAFECOOKIE challenge response missing fields");
        }

        const std::vector<std::uint8_t> server_hash = detail::hex_decode(*server_hash_hex);
        const std::vector<std::uint8_t> server_nonce = detail::hex_decode(*server_nonce_hex);
        if (server_hash.size() != 32 || server_nonce.size() != 32) {
            throw Error("SAFECOOKIE challenge response has invalid sizes");
        }

        std::vector<std::uint8_t> server_message;
        server_message.reserve(cookie.size() + client_nonce.size() + server_nonce.size());
        server_message.insert(server_message.end(), cookie.begin(), cookie.end());
        server_message.insert(server_message.end(), client_nonce.begin(), client_nonce.end());
        server_message.insert(server_message.end(), server_nonce.begin(), server_nonce.end());

        const std::vector<std::uint8_t> expected_server_hash = hmac_sha256(
            "Tor safe cookie authentication server-to-controller hash",
            server_message);
        if (server_hash != expected_server_hash) {
            throw Error("SAFECOOKIE server hash validation failed");
        }

        const std::vector<std::uint8_t> client_hash = hmac_sha256(
            "Tor safe cookie authentication controller-to-server hash",
            server_message);
        send_command("AUTHENTICATE " + detail::hex_encode(client_hash));
        authenticated_ = true;
        return;
    }
    if (info.has_auth_method("HASHEDPASSWORD")) {
        authenticate_password(password);
        return;
    }
    throw Error("no supported authentication method available");
}

std::map<std::string, std::string> ControlClient::get_info(const std::vector<std::string>& keys) {
    if (keys.empty()) {
        return {};
    }
    std::ostringstream command;
    command << "GETINFO";
    for (const std::string& key : keys) {
        command << ' ' << key;
    }

    const ControlReply reply = send_command(command.str());
    std::map<std::string, std::string> values;
    for (const std::string& line : meaningful_lines(reply)) {
        const auto [key, value] = detail::split_key_value(line);
        values.emplace(key, value ? detail::unescape_quoted(*value) : std::string());
    }
    return values;
}

std::optional<std::string> ControlClient::get_info_single(const std::string& key) {
    const auto values = get_info({key});
    const auto iter = values.find(key);
    if (iter == values.end()) {
        return std::nullopt;
    }
    return iter->second;
}

std::vector<KeyValue> ControlClient::get_conf(const std::vector<std::string>& keys) {
    if (keys.empty()) {
        return {};
    }
    std::ostringstream command;
    command << "GETCONF";
    for (const std::string& key : keys) {
        command << ' ' << key;
    }

    const ControlReply reply = send_command(command.str());
    std::vector<KeyValue> values;
    for (const std::string& line : meaningful_lines(reply)) {
        const auto [key, value] = detail::split_key_value(line);
        values.push_back(KeyValue{key, value ? std::optional<std::string>(detail::unescape_quoted(*value)) : std::nullopt});
    }
    return values;
}

void ControlClient::set_conf(const std::vector<KeyValue>& entries) {
    if (entries.empty()) {
        return;
    }
    std::ostringstream command;
    command << "SETCONF";
    for (const KeyValue& entry : entries) {
        command << ' ' << entry.key;
        if (entry.value) {
            command << '=' << detail::quote_if_needed(*entry.value);
        }
    }
    send_command(command.str());
}

void ControlClient::reset_conf(const std::vector<KeyValue>& entries) {
    if (entries.empty()) {
        return;
    }
    std::ostringstream command;
    command << "RESETCONF";
    for (const KeyValue& entry : entries) {
        command << ' ' << entry.key;
        if (entry.value) {
            command << '=' << detail::quote_if_needed(*entry.value);
        }
    }
    send_command(command.str());
}

void ControlClient::save_conf(bool force) {
    send_command(force ? "SAVECONF FORCE" : "SAVECONF");
}

void ControlClient::signal(const std::string& signal_name) {
    send_command("SIGNAL " + signal_name);
}

void ControlClient::set_events(const std::vector<std::string>& event_codes, bool extended) {
    std::ostringstream command;
    command << "SETEVENTS";
    if (extended) {
        command << " EXTENDED";
    }
    for (const std::string& event_code : event_codes) {
        command << ' ' << event_code;
    }
    send_command(command.str());
}

std::optional<AsyncEvent> ControlClient::poll_event(std::chrono::milliseconds timeout) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!pending_events_.empty()) {
        AsyncEvent event = std::move(pending_events_.front());
        pending_events_.pop_front();
        return event;
    }

    ControlReply reply;
    try {
        reply = read_reply_locked(timeout);
    } catch (const Error& error) {
        if (std::string_view(error.what()) == "socket operation timed out") {
            return std::nullopt;
        }
        throw;
    }
    if (!reply.async()) {
        throw Error("received synchronous reply while waiting for async event");
    }
    return make_event(reply);
}

AddOnionResponse ControlClient::add_onion(const AddOnionRequest& request) {
    if (request.key_blob.empty()) {
        throw Error("ADD_ONION requires a key blob");
    }
    std::ostringstream command;
    command << "ADD_ONION " << request.key_blob;
    if (!request.flags.empty()) {
        command << " Flags=" << detail::join(request.flags, ",");
    }
    if (request.max_streams > 0) {
        command << " MaxStreams=" << request.max_streams;
    }
    for (const auto& port : request.ports) {
        command << " Port=" << port.first;
        if (!port.second.empty()) {
            command << ',' << port.second;
        }
    }
    for (const std::string& auth_blob : request.client_auth_v3) {
        command << " ClientAuthV3=" << auth_blob;
    }

    const ControlReply reply = send_command(command.str());
    AddOnionResponse response;
    response.raw_reply = reply;

    for (const std::string& line : meaningful_lines(reply)) {
        const auto [key, value] = detail::split_key_value(line);
        if (!value) {
            continue;
        }
        if (key == "ServiceID") {
            response.service_id = *value;
        } else if (key == "PrivateKey") {
            response.private_key_blob = *value;
        }
    }
    if (response.service_id.empty()) {
        throw Error("ADD_ONION did not return a service ID");
    }
    return response;
}

void ControlClient::del_onion(const std::string& service_id) {
    if (service_id.empty()) {
        return;
    }
    send_command("DEL_ONION " + service_id);
}

}  // namespace torpp
