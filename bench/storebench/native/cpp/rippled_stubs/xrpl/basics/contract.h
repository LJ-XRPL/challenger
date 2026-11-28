// Minimal stand-in for rippled's <xrpl/basics/contract.h>, so that the real
// xrpl/nodestore/detail/codec.h can be compiled without the rest of libxrpl.
// Only Throw<> is needed; the real one additionally logs before throwing.
#pragma once

#include <exception>
#include <string>
#include <utility>

namespace xrpl {

template <class E, class... Args>
[[noreturn]] inline void
Throw(Args&&... args)
{
    throw E(std::forward<Args>(args)...);
}

}  // namespace xrpl
