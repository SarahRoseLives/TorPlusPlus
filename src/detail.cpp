#include "detail.hpp"

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iterator>
#include <netdb.h>
#include <poll.h>
#include <sstream>
#include <stdexcept>
#include <sys/socket.h>
#include <unistd.h>

#include <torpp/common.hpp>

namespace torpp::detail {

namespace {

int to_poll_timeout(std::chrono::milliseconds timeout) {
    if (timeout.count() < 0) {
        return -1;
    }
    if (timeout.count() > static_cast<long long>(std::numeric_limits<int>::max())) {
        return std::numeric_limits<int>::max();
    }
    return static_cast<int>(timeout.count());
}

void wait_for_fd(int fd, short events, std::chrono::milliseconds timeout) {
    pollfd descriptor{fd, events, 0};
    const int result = ::poll(&descriptor, 1, to_poll_timeout(timeout));
    if (result == 0) {
        throw Error("socket operation timed out");
    }
    if (result < 0) {
        throw Error("poll failed: " + std::string(std::strerror(errno)));
    }
    if (descriptor.revents & (POLLERR | POLLHUP | POLLNVAL)) {
        throw Error("socket closed while waiting for IO");
    }
}

std::string trim_copy(std::string value) {
    value.erase(value.begin(), std::find_if(value.begin(), value.end(), [](unsigned char ch) { return !std::isspace(ch); }));
    value.erase(std::find_if(value.rbegin(), value.rend(), [](unsigned char ch) { return !std::isspace(ch); }).base(), value.end());
    return value;
}

}  // namespace

std::string trim(std::string_view value) {
    return trim_copy(std::string(value));
}

std::vector<std::string> split(std::string_view value, char delimiter) {
    std::vector<std::string> items;
    std::string current;
    for (char ch : value) {
        if (ch == delimiter) {
            items.push_back(current);
            current.clear();
            continue;
        }
        current.push_back(ch);
    }
    items.push_back(current);
    return items;
}

std::string join(const std::vector<std::string>& values, std::string_view delimiter) {
    std::ostringstream out;
    for (std::size_t index = 0; index < values.size(); ++index) {
        if (index != 0) {
            out << delimiter;
        }
        out << values[index];
    }
    return out.str();
}

std::pair<std::string, std::optional<std::string>> split_key_value(std::string_view value, char delimiter) {
    const std::size_t pos = value.find(delimiter);
    if (pos == std::string_view::npos) {
        return {std::string(value), std::nullopt};
    }
    return {std::string(value.substr(0, pos)), std::string(value.substr(pos + 1))};
}

std::string quote_if_needed(std::string_view value) {
    const bool needs_quotes = value.empty() || std::any_of(value.begin(), value.end(), [](unsigned char ch) {
        return std::isspace(ch) || ch == '"' || ch == '\\' || ch == '=';
    });
    if (!needs_quotes) {
        return std::string(value);
    }

    std::string quoted;
    quoted.reserve(value.size() + 2);
    quoted.push_back('"');
    for (char ch : value) {
        if (ch == '"' || ch == '\\') {
            quoted.push_back('\\');
        }
        quoted.push_back(ch);
    }
    quoted.push_back('"');
    return quoted;
}

std::string unescape_quoted(std::string_view value) {
    if (value.size() >= 2 && value.front() == '"' && value.back() == '"') {
        std::string unescaped;
        unescaped.reserve(value.size() - 2);
        bool escaped = false;
        for (std::size_t i = 1; i + 1 < value.size(); ++i) {
            const char ch = value[i];
            if (escaped) {
                unescaped.push_back(ch);
                escaped = false;
                continue;
            }
            if (ch == '\\') {
                escaped = true;
                continue;
            }
            unescaped.push_back(ch);
        }
        return unescaped;
    }
    return std::string(value);
}

std::vector<std::uint8_t> read_binary_file(const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        throw Error("unable to open file: " + path.string());
    }
    return std::vector<std::uint8_t>(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
}

std::string read_text_file(const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        throw Error("unable to open file: " + path.string());
    }
    return std::string(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
}

void write_text_file(const std::filesystem::path& path, std::string_view value) {
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    if (!file) {
        throw Error("unable to open file for writing: " + path.string());
    }
    file.write(value.data(), static_cast<std::streamsize>(value.size()));
    if (!file) {
        throw Error("unable to write file: " + path.string());
    }
}

std::string hex_encode(const std::vector<std::uint8_t>& bytes) {
    static constexpr char digits[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (std::uint8_t byte : bytes) {
        out.push_back(digits[(byte >> 4U) & 0xFU]);
        out.push_back(digits[byte & 0xFU]);
    }
    return out;
}

std::string hex_encode(std::string_view bytes) {
    return hex_encode(std::vector<std::uint8_t>(bytes.begin(), bytes.end()));
}

std::vector<std::uint8_t> hex_decode(std::string_view value) {
    if ((value.size() % 2U) != 0U) {
        throw Error("invalid hex string length");
    }
    std::vector<std::uint8_t> out;
    out.reserve(value.size() / 2U);
    for (std::size_t i = 0; i < value.size(); i += 2) {
        unsigned int byte = 0;
        const std::string piece(value.substr(i, 2));
        if (std::sscanf(piece.c_str(), "%02x", &byte) != 1) {
            throw Error("invalid hex string");
        }
        out.push_back(static_cast<std::uint8_t>(byte));
    }
    return out;
}

std::optional<int> extract_progress(std::string_view bootstrap_line) {
    const std::string token = "PROGRESS=";
    const std::size_t pos = bootstrap_line.find(token);
    if (pos == std::string_view::npos) {
        return std::nullopt;
    }
    int progress = 0;
    const char* begin = bootstrap_line.data() + pos + token.size();
    const char* end = bootstrap_line.data() + bootstrap_line.size();
    const auto [ptr, ec] = std::from_chars(begin, end, progress);
    if (ec != std::errc()) {
        return std::nullopt;
    }
    return progress;
}

std::uint16_t parse_control_port_file(std::string_view file_contents) {
    const std::string text = trim(file_contents);
    const std::size_t colon = text.rfind(':');
    std::string port_text = colon == std::string::npos ? text : text.substr(colon + 1);
    const std::size_t equals = port_text.rfind('=');
    if (equals != std::string::npos) {
        port_text = port_text.substr(equals + 1);
    }
    port_text = trim_copy(port_text);
    int port = 0;
    const auto [ptr, ec] = std::from_chars(port_text.data(), port_text.data() + port_text.size(), port);
    if (ec != std::errc() || ptr != port_text.data() + port_text.size() || port <= 0 || port > 65535) {
        throw Error("unable to parse control port file contents");
    }
    return static_cast<std::uint16_t>(port);
}

std::pair<std::string, std::uint16_t> split_host_port(const std::string& host_port) {
    if (host_port.empty()) {
        throw Error("proxy address is empty");
    }
    if (host_port.front() == '[') {
        const std::size_t closing = host_port.find(']');
        const std::size_t colon = host_port.find(':', closing);
        if (closing == std::string::npos || colon == std::string::npos) {
            throw Error("invalid host:port: " + host_port);
        }
        return {host_port.substr(1, closing - 1), static_cast<std::uint16_t>(std::stoi(host_port.substr(colon + 1)))};
    }
    const std::size_t colon = host_port.rfind(':');
    if (colon == std::string::npos) {
        throw Error("invalid host:port: " + host_port);
    }
    return {host_port.substr(0, colon), static_cast<std::uint16_t>(std::stoi(host_port.substr(colon + 1)))};
}

int connect_tcp_socket(const std::string& host, std::uint16_t port, std::chrono::milliseconds timeout) {
    addrinfo hints{};
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;

    addrinfo* results = nullptr;
    const std::string port_text = std::to_string(port);
    const int gai = ::getaddrinfo(host.c_str(), port_text.c_str(), &hints, &results);
    if (gai != 0) {
        throw Error("getaddrinfo failed for " + host + ":" + port_text + ": " + gai_strerror(gai));
    }

    int last_error = 0;
    for (addrinfo* candidate = results; candidate != nullptr; candidate = candidate->ai_next) {
        int fd = ::socket(candidate->ai_family, candidate->ai_socktype | SOCK_CLOEXEC, candidate->ai_protocol);
        if (fd < 0) {
            last_error = errno;
            continue;
        }

        const int flags = ::fcntl(fd, F_GETFL, 0);
        if (flags >= 0) {
            ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        }

        const int rc = ::connect(fd, candidate->ai_addr, candidate->ai_addrlen);
        if (rc == 0) {
            ::fcntl(fd, F_SETFL, flags);
            ::freeaddrinfo(results);
            return fd;
        }
        if (errno == EINPROGRESS) {
            try {
                wait_for_fd(fd, POLLOUT, timeout);
                int so_error = 0;
                socklen_t so_error_len = sizeof(so_error);
                if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_error, &so_error_len) == 0 && so_error == 0) {
                    ::fcntl(fd, F_SETFL, flags);
                    ::freeaddrinfo(results);
                    return fd;
                }
                last_error = so_error;
            } catch (...) {
                ::close(fd);
                ::freeaddrinfo(results);
                throw;
            }
        } else {
            last_error = errno;
        }
        ::close(fd);
    }

    ::freeaddrinfo(results);
    throw Error("unable to connect socket: " + std::string(std::strerror(last_error)));
}

void close_fd(int fd) noexcept {
    if (fd >= 0) {
        ::close(fd);
    }
}

void write_all(int fd, std::string_view bytes) {
    std::size_t written = 0;
    while (written < bytes.size()) {
        const ssize_t rc = ::send(fd, bytes.data() + written, bytes.size() - written, MSG_NOSIGNAL);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            throw Error("socket write failed: " + std::string(std::strerror(errno)));
        }
        written += static_cast<std::size_t>(rc);
    }
}

std::string read_line(int fd, std::string& buffer, std::chrono::milliseconds timeout) {
    while (true) {
        const std::size_t newline = buffer.find('\n');
        if (newline != std::string::npos) {
            std::string line = buffer.substr(0, newline);
            buffer.erase(0, newline + 1);
            if (!line.empty() && line.back() == '\r') {
                line.pop_back();
            }
            return line;
        }

        wait_for_fd(fd, POLLIN, timeout);
        char chunk[1024];
        const ssize_t rc = ::recv(fd, chunk, sizeof(chunk), 0);
        if (rc == 0) {
            throw Error("socket closed by peer");
        }
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            throw Error("socket read failed: " + std::string(std::strerror(errno)));
        }
        buffer.append(chunk, static_cast<std::size_t>(rc));
    }
}

std::vector<std::uint8_t> read_exact(int fd, std::size_t size, std::chrono::milliseconds timeout) {
    std::vector<std::uint8_t> out(size);
    std::size_t read = 0;
    while (read < size) {
        wait_for_fd(fd, POLLIN, timeout);
        const ssize_t rc = ::recv(fd, out.data() + read, size - read, 0);
        if (rc == 0) {
            throw Error("socket closed by peer");
        }
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            throw Error("socket read failed: " + std::string(std::strerror(errno)));
        }
        read += static_cast<std::size_t>(rc);
    }
    return out;
}

std::vector<std::uint8_t> read_some(int fd, std::size_t max_bytes, std::chrono::milliseconds timeout) {
    wait_for_fd(fd, POLLIN, timeout);
    std::vector<std::uint8_t> out(max_bytes);
    const ssize_t rc = ::recv(fd, out.data(), out.size(), 0);
    if (rc == 0) {
        return {};
    }
    if (rc < 0) {
        if (errno == EINTR) {
            return read_some(fd, max_bytes, timeout);
        }
        throw Error("socket read failed: " + std::string(std::strerror(errno)));
    }
    out.resize(static_cast<std::size_t>(rc));
    return out;
}

}  // namespace torpp::detail
