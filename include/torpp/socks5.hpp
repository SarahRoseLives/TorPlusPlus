#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include <torpp/common.hpp>

namespace torpp {

class TcpStream {
public:
    TcpStream() = default;
    explicit TcpStream(int socket_fd) noexcept;
    ~TcpStream();

    TcpStream(const TcpStream&) = delete;
    TcpStream& operator=(const TcpStream&) = delete;
    TcpStream(TcpStream&& other) noexcept;
    TcpStream& operator=(TcpStream&& other) noexcept;

    [[nodiscard]] bool connected() const noexcept;
    [[nodiscard]] int native_handle() const noexcept;

    void close();
    std::size_t write(std::string_view bytes);
    std::string read_some(std::size_t max_bytes = 4096);

private:
    int socket_fd_ = -1;
};

struct DialerConfig {
    std::optional<std::string> proxy_address;
    std::optional<std::string> username;
    std::optional<std::string> password;
    bool skip_enable_network = false;
};

class Dialer {
public:
    Dialer() = default;
    Dialer(std::string proxy_address, std::chrono::milliseconds timeout = std::chrono::seconds(10));

    [[nodiscard]] const std::string& proxy_address() const noexcept;

    void set_timeout(std::chrono::milliseconds timeout) noexcept;
    void set_basic_auth(std::string username, std::string password);

    TcpStream connect(const std::string& host, std::uint16_t port) const;

private:
    std::string proxy_address_;
    std::chrono::milliseconds timeout_ = std::chrono::seconds(10);
    std::optional<std::string> username_;
    std::optional<std::string> password_;
};

}  // namespace torpp
