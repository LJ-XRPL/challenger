// Minimal stand-in for rippled's <xrpl/protocol/HashPrefix.h> (see contract.h stub).
// Values are computed exactly as the real header does (three chars, low byte 0).
#pragma once

#include <cstdint>

namespace xrpl {

namespace detail {

constexpr std::uint32_t
makeHashPrefix(char a, char b, char c)
{
    return (static_cast<std::uint32_t>(a) << 24) + (static_cast<std::uint32_t>(b) << 16) +
        (static_cast<std::uint32_t>(c) << 8);
}

}  // namespace detail

enum class HashPrefix : std::uint32_t {
    TransactionId = detail::makeHashPrefix('T', 'X', 'N'),
    TxNode = detail::makeHashPrefix('S', 'N', 'D'),
    LeafNode = detail::makeHashPrefix('M', 'L', 'N'),
    InnerNode = detail::makeHashPrefix('M', 'I', 'N'),
    LedgerMaster = detail::makeHashPrefix('L', 'W', 'R'),
};

}  // namespace xrpl
