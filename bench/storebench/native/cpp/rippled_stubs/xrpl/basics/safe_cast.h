// Minimal stand-in for rippled's <xrpl/basics/safe_cast.h> (see contract.h stub).
// codec.h only uses safeCast<HashPrefix>(std::uint32_t).
#pragma once

#include <type_traits>

namespace xrpl {

template <class Dest, class Src>
inline constexpr Dest
safeCast(Src s) noexcept
{
    return static_cast<Dest>(s);
}

template <class Dest, class Src>
inline constexpr Dest
unsafeCast(Src s) noexcept
{
    return static_cast<Dest>(s);
}

}  // namespace xrpl
