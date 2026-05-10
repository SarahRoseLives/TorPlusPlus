#include <torpp/socks5.hpp>

#include <arpa/inet.h>

#include <array>
#include <utility>
#include <vector>

#include "detail.hpp"

namespace torpp {

TcpStream::TcpStream(int socket_fd) noexcept : socket_fd_(socket_fd) {}

TcpStream::~TcpStream() {
    close();
}

TcpStream::TcpStream(TcpStream&& other) noexcept {
    *this = std::move(other);
}

TcpStream& TcpStream::operator=(TcpStream&& other) noexcept {
    if (this == &other) {
        return *this;
    }
    close();
    socket_fd_ = std::exchange(other.socket_fd_, -1);
    return *this;
}

bool TcpStream::connected() const noexcept {
    return socket_fd_ >= 0;
}

int TcpStream::native_handle() const noexcept {
    return socket_fd_;
}

void TcpStream::close() {
    if (socket_fd_ >= 0) {
        detail::close_fd(socket_fd_);
        socket_fd_ = -1;
    }
}

std::size_t TcpStream::write(std::string_view bytes) {
    detail::write_all(socket_fd_, bytes);
    return bytes.size();
}

std::string TcpStream::read_some(std::size_t max_bytes) {
    const auto bytes = detail::read_some(socket_fd_, max_bytes, std::chrono::seconds(10));
    return std::string(bytes.begin(), bytes.end());
}

Dialer::Dialer(std::string proxy_address, std::chrono::milliseconds timeout)
    : proxy_address_(std::move(proxy_address)), timeout_(timeout) {}

const std::string& Dialer::proxy_address() const noexcept {
    return proxy_address_;
}

void Dialer::set_timeout(std::chrono::milliseconds timeout) noexcept {
    timeout_ = timeout;
}

void Dialer::set_basic_auth(std::string username, std::string password) {
    username_ = std::move(username);
    password_ = std::move(password);
}

TcpStream Dialer::connect(const std::string& host, std::uint16_t port) const {
    if (proxy_address_.empty()) {
        throw Error("proxy address is not configured");
    }
    const auto [proxy_host, proxy_port] = detail::split_host_port(proxy_address_);
    const int fd = detail::connect_tcp_socket(proxy_host, proxy_port, timeout_);

    try {
        std::vector<std::uint8_t> greeting{0x05, 0x01, static_cast<std::uint8_t>(username_ ? 0x02 : 0x00)};
        detail::write_all(fd, std::string_view(reinterpret_cast<const char*>(greeting.data()), greeting.size()));

        const auto method_reply = detail::read_exact(fd, 2, timeout_);
        if (method_reply[0] != 0x05) {
            throw Error("unexpected SOCKS version in method reply");
        }
        if (method_reply[1] == 0xFF) {
            throw Error("SOCKS proxy rejected all authentication methods");
        }
        if (method_reply[1] == 0x02) {
            if (!username_ || !password_) {
                throw Error("SOCKS proxy requested username/password but none was configured");
            }
            if (username_->size() > 255 || password_->size() > 255) {
                throw Error("SOCKS username/password too long");
            }
            std::vector<std::uint8_t> auth_request{
                0x01,
                static_cast<std::uint8_t>(username_->size()),
            };
            auth_request.insert(auth_request.end(), username_->begin(), username_->end());
            auth_request.push_back(static_cast<std::uint8_t>(password_->size()));
            auth_request.insert(auth_request.end(), password_->begin(), password_->end());
            detail::write_all(fd, std::string_view(reinterpret_cast<const char*>(auth_request.data()), auth_request.size()));
            const auto auth_reply = detail::read_exact(fd, 2, timeout_);
            if (auth_reply[1] != 0x00) {
                throw Error("SOCKS username/password authentication failed");
            }
        } else if (method_reply[1] != 0x00) {
            throw Error("unsupported SOCKS auth method selected");
        }

        std::vector<std::uint8_t> request{0x05, 0x01, 0x00};
        in_addr ipv4{};
        in6_addr ipv6{};
        if (::inet_pton(AF_INET, host.c_str(), &ipv4) == 1) {
            request.push_back(0x01);
            const auto* bytes = reinterpret_cast<const std::uint8_t*>(&ipv4);
            request.insert(request.end(), bytes, bytes + sizeof(ipv4));
        } else if (::inet_pton(AF_INET6, host.c_str(), &ipv6) == 1) {
            request.push_back(0x04);
            const auto* bytes = reinterpret_cast<const std::uint8_t*>(&ipv6);
            request.insert(request.end(), bytes, bytes + sizeof(ipv6));
        } else {
            if (host.size() > 255) {
                throw Error("SOCKS hostname is too long");
            }
            request.push_back(0x03);
            request.push_back(static_cast<std::uint8_t>(host.size()));
            request.insert(request.end(), host.begin(), host.end());
        }
        request.push_back(static_cast<std::uint8_t>((port >> 8U) & 0xFFU));
        request.push_back(static_cast<std::uint8_t>(port & 0xFFU));
        detail::write_all(fd, std::string_view(reinterpret_cast<const char*>(request.data()), request.size()));

        const auto response_prefix = detail::read_exact(fd, 4, timeout_);
        if (response_prefix[0] != 0x05) {
            throw Error("unexpected SOCKS version in connect reply");
        }
        if (response_prefix[1] != 0x00) {
            throw Error("SOCKS connect failed with status " + std::to_string(response_prefix[1]));
        }

        std::size_t address_bytes = 0;
        switch (response_prefix[3]) {
            case 0x01:
                address_bytes = 4;
                break;
            case 0x04:
                address_bytes = 16;
                break;
            case 0x03: {
                const auto length = detail::read_exact(fd, 1, timeout_);
                address_bytes = length[0];
                break;
            }
            default:
                throw Error("unsupported SOCKS bind address type");
        }
        (void)detail::read_exact(fd, address_bytes + 2, timeout_);
        return TcpStream(fd);
    } catch (...) {
        detail::close_fd(fd);
        throw;
    }
}

}  // namespace torpp
