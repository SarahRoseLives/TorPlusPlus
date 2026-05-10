#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace torpp::detail {

std::string trim(std::string_view value);
std::vector<std::string> split(std::string_view value, char delimiter);
std::string join(const std::vector<std::string>& values, std::string_view delimiter);
std::pair<std::string, std::optional<std::string>> split_key_value(std::string_view value, char delimiter = '=');
std::string quote_if_needed(std::string_view value);
std::string unescape_quoted(std::string_view value);

std::vector<std::uint8_t> read_binary_file(const std::filesystem::path& path);
std::string read_text_file(const std::filesystem::path& path);
void write_text_file(const std::filesystem::path& path, std::string_view value);

std::string hex_encode(const std::vector<std::uint8_t>& bytes);
std::string hex_encode(std::string_view bytes);
std::vector<std::uint8_t> hex_decode(std::string_view value);

std::optional<int> extract_progress(std::string_view bootstrap_line);
std::uint16_t parse_control_port_file(std::string_view file_contents);
std::pair<std::string, std::uint16_t> split_host_port(const std::string& host_port);

int connect_tcp_socket(const std::string& host, std::uint16_t port, std::chrono::milliseconds timeout);
void close_fd(int fd) noexcept;
void write_all(int fd, std::string_view bytes);
std::string read_line(int fd, std::string& buffer, std::chrono::milliseconds timeout);
std::vector<std::uint8_t> read_exact(int fd, std::size_t size, std::chrono::milliseconds timeout);
std::vector<std::uint8_t> read_some(int fd, std::size_t max_bytes, std::chrono::milliseconds timeout);

}  // namespace torpp::detail
