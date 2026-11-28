// Minimal stand-in for rippled's <xrpl/nodestore/NodeObject.h> (see contract.h stub).
// The enum values are copied from the real header; codec.h only needs
// NodeObjectType::Unknown.
#pragma once

#include <cstdint>

namespace xrpl {

enum class NodeObjectType : std::uint32_t {
    Unknown = 0,
    Ledger = 1,
    AccountNode = 3,
    TransactionNode = 4,
    Dummy = 512,  // an invalid or missing object
};

}  // namespace xrpl
