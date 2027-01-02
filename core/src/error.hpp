#pragma once
#include "pmcore.h"
#include <exception>

namespace pm {

// Used inside the core only. The C API turns it into its status code.
class Error : public std::exception {
public:
    explicit Error(pm_status status) noexcept : status_(status) {}
    pm_status status() const noexcept { return status_; }
    const char* what() const noexcept override { return "pm::Error"; }

private:
    pm_status status_;
};

}
