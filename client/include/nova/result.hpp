// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <stdexcept>
#include <string>
#include <utility>
#include <variant>

#include "nova/protocol/errors.hpp"

namespace nova {

using ErrorCode = protocol::ErrorCode;
using Error = protocol::ErrorInfo;

inline Error make_error(ErrorCode code, std::string message) { return Error::make(code, std::move(message)); }

class BadResultAccess : public std::logic_error {
public:
    explicit BadResultAccess(const Error& e)
        : std::logic_error("nova::Result has no value: " + std::string(protocol::to_string(e.code)) + ": " + e.message) {}
};

// Either a value or an Error. value() on an error throws BadResultAccess.
template <typename T>
class Result {
public:
    Result(T value) : v_(std::in_place_index<0>, std::move(value)) {}  // NOLINT(implicit)
    Result(Error error) : v_(std::in_place_index<1>, std::move(error)) {}  // NOLINT(implicit)

    bool ok() const { return v_.index() == 0; }
    explicit operator bool() const { return ok(); }

    T& value() & { check(); return std::get<0>(v_); }
    const T& value() const& { check(); return std::get<0>(v_); }
    T&& value() && { check(); return std::get<0>(std::move(v_)); }
    T* operator->() { return &value(); }
    const T* operator->() const { return &value(); }
    T& operator*() { return value(); }
    const T& operator*() const { return value(); }

    // Precondition: !ok().
    const Error& error() const { return std::get<1>(v_); }
    ErrorCode code() const { return ok() ? ErrorCode::Internal : error().code; }

private:
    void check() const { if (!ok()) throw BadResultAccess(std::get<1>(v_)); }
    std::variant<T, Error> v_;
};

template <>
class Result<void> {
public:
    Result() = default;
    Result(Error error) : err_(std::move(error)), ok_(false) {}  // NOLINT(implicit)
    bool ok() const { return ok_; }
    explicit operator bool() const { return ok_; }
    void value() const { if (!ok_) throw BadResultAccess(err_); }
    const Error& error() const { return err_; }
    ErrorCode code() const { return err_.code; }

private:
    Error err_;
    bool ok_ = true;
};

}  // namespace nova
