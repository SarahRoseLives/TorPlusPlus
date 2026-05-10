#pragma once

#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace torpp {

class Error : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

struct KeyValue {
    std::string key;
    std::optional<std::string> value;
};

struct ControlReply {
    int status = 0;
    std::string reply;
    std::vector<std::string> data;
    std::vector<std::string> raw_lines;

    [[nodiscard]] bool ok() const noexcept {
        return status == 250 || status == 251 || status == 650;
    }

    [[nodiscard]] bool async() const noexcept {
        return status == 650;
    }

    [[nodiscard]] std::vector<std::string> data_with_reply() const {
        std::vector<std::string> result = data;
        if (!reply.empty()) {
            result.push_back(reply);
        }
        return result;
    }
};

struct AsyncEvent {
    std::string keyword;
    ControlReply reply;
};

}  // namespace torpp
