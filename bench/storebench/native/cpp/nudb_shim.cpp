// NuDB shim for storebench.
//
// Mirrors rippled's NuDB node-store backend
// (src/libxrpl/nodestore/backend/NuDBFactory.cpp, class NuDBBackend):
//   * files nudb.dat / nudb.key / nudb.log in one folder
//   * nudb::create<nudb::xxhasher>(.., appnum = 1, make_uid(), make_salt(),
//     key size 32, block size, load factor 0.50)
//   * db.set_burst(burstSize)
//   * insert: EncodedBlob (8 zero bytes, 1 type byte, payload) passed through
//     nodeobjectCompress, then db.insert(); key_exists is not an error
//   * fetch: db.fetch() -> nodeobjectDecompress -> DecodedBlob
//
// nodeobjectCompress / nodeobjectDecompress and the varint are NOT
// reimplemented here: this file includes rippled's real
// xrpl/nodestore/detail/codec.h (and through it Varint.h). Only four
// heavyweight headers that codec.h includes are replaced by small stubs in
// cpp/rippled_stubs (contract.h, safe_cast.h, NodeObject.h, HashPrefix.h).

#include <xrpl/nodestore/detail/codec.h>

#include <nudb/context.hpp>
#include <nudb/create.hpp>
#include <nudb/detail/buffer.hpp>
#include <nudb/error.hpp>
#include <nudb/file.hpp>
#include <nudb/store.hpp>
#include <nudb/version.hpp>
#include <nudb/xxhasher.hpp>

#include <boost/version.hpp>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <exception>
#include <filesystem>
#include <string>
#include <vector>

namespace {

void
setErr(char* err, std::size_t errlen, std::string const& msg)
{
    if (err == nullptr || errlen == 0)
        return;
    std::snprintf(err, errlen, "%s", msg.c_str());
}

// EncodedBlob (include/xrpl/nodestore/detail/EncodedBlob.h): 8 zero bytes,
// one NodeObjectType byte, then the payload.
struct Encoded
{
    std::vector<std::uint8_t> buf;

    void
    set(std::uint8_t type, std::uint8_t const* data, std::size_t len)
    {
        buf.resize(len + 9);
        std::memset(buf.data(), 0, 8);
        buf[8] = type;
        std::memcpy(buf.data() + 9, data, len);
    }
};

}  // namespace

extern "C" {

struct sb_nudb
{
    nudb::store db;
    std::string dir;
    std::string lastError;
};

typedef void (*sb_data_cb)(void* ctx, std::uint8_t type, std::uint8_t const* data, std::size_t len);

sb_nudb*
sb_nudb_open(
    char const* dir,
    int createIfMissing,
    std::uint64_t burstBytes,
    std::uint64_t blockSize,
    char* err,
    std::size_t errlen)
{
    try
    {
        using namespace std::filesystem;
        auto h = new sb_nudb;
        h->dir = dir;
        auto const folder = path(h->dir);
        auto const dp = (folder / "nudb.dat").string();
        auto const kp = (folder / "nudb.key").string();
        auto const lp = (folder / "nudb.log").string();
        nudb::error_code ec;
        if (createIfMissing)
        {
            create_directories(folder);
            // rippled: kAppNum = 1, keyBytes = 32, load factor 0.50
            nudb::create<nudb::xxhasher>(
                dp, kp, lp, 1, nudb::make_uid(), nudb::make_salt(), 32, blockSize, 0.50, ec);
            if (ec == nudb::errc::file_exists)
                ec = {};
            if (ec)
            {
                setErr(err, errlen, "nudb::create: " + ec.message());
                delete h;
                return nullptr;
            }
        }
        h->db.open(dp, kp, lp, ec);
        if (ec)
        {
            setErr(err, errlen, "nudb open: " + ec.message());
            delete h;
            return nullptr;
        }
        if (h->db.appnum() != 1)
        {
            setErr(err, errlen, "nodestore: unknown appnum");
            delete h;
            return nullptr;
        }
        h->db.set_burst(burstBytes);
        return h;
    }
    catch (std::exception const& e)
    {
        setErr(err, errlen, e.what());
        return nullptr;
    }
}

// Returns 0 = inserted, 1 = key already existed, -1 = error.
int
sb_nudb_insert(
    sb_nudb* h,
    std::uint8_t const* key,
    std::uint8_t type,
    std::uint8_t const* data,
    std::size_t len)
{
    try
    {
        thread_local Encoded e;
        e.set(type, data, len);
        nudb::error_code ec;
        nudb::detail::buffer bf;
        auto const result = xrpl::node_store::nodeobjectCompress(e.buf.data(), e.buf.size(), bf);
        h->db.insert(key, result.first, result.second, ec);
        if (ec == nudb::error::key_exists)
            return 1;
        if (ec)
        {
            h->lastError = ec.message();
            return -1;
        }
        return 0;
    }
    catch (std::exception const& e)
    {
        h->lastError = e.what();
        return -1;
    }
}

// Returns 0 = found (cb called once), 1 = not found, -1 = error, -2 = corrupt.
int
sb_nudb_fetch(sb_nudb* h, std::uint8_t const* key, sb_data_cb cb, void* ctx)
{
    try
    {
        int status = 0;
        nudb::error_code ec;
        h->db.fetch(
            key,
            [&](void const* data, std::size_t size) {
                nudb::detail::buffer bf;
                auto const result = xrpl::node_store::nodeobjectDecompress(data, size, bf);
                // DecodedBlob: bytes 0..7 unused, byte 8 type, 9.. payload
                if (result.second <= 9)
                {
                    status = -2;
                    return;
                }
                auto const* p = static_cast<std::uint8_t const*>(result.first);
                cb(ctx, p[8], p + 9, result.second - 9);
            },
            ec);
        if (ec == nudb::error::key_not_found)
            return 1;
        if (ec)
        {
            h->lastError = ec.message();
            return -1;
        }
        return status;
    }
    catch (std::exception const& e)
    {
        h->lastError = e.what();
        return -1;
    }
}

// Closes the database; NuDB commits all pending data before closing.
int
sb_nudb_close(sb_nudb* h, char* err, std::size_t errlen)
{
    int rc = 0;
    try
    {
        if (h->db.is_open())
        {
            nudb::error_code ec;
            h->db.close(ec);
            if (ec)
            {
                setErr(err, errlen, "nudb close: " + ec.message());
                rc = -1;
            }
        }
    }
    catch (std::exception const& e)
    {
        setErr(err, errlen, e.what());
        rc = -1;
    }
    delete h;
    return rc;
}

char const*
sb_nudb_last_error(sb_nudb* h)
{
    return h->lastError.c_str();
}

// Codec-only entry points (used by unit tests and for size accounting):
// encode exactly what rippled hands to nudb::store::insert.
int
sb_codec_compress(std::uint8_t type, std::uint8_t const* data, std::size_t len, sb_data_cb cb, void* ctx)
{
    try
    {
        Encoded e;
        e.set(type, data, len);
        nudb::detail::buffer bf;
        auto const result = xrpl::node_store::nodeobjectCompress(e.buf.data(), e.buf.size(), bf);
        cb(ctx, type, static_cast<std::uint8_t const*>(result.first), result.second);
        return 0;
    }
    catch (std::exception const&)
    {
        return -1;
    }
}

int
sb_codec_decompress(std::uint8_t const* data, std::size_t len, sb_data_cb cb, void* ctx)
{
    try
    {
        nudb::detail::buffer bf;
        auto const result = xrpl::node_store::nodeobjectDecompress(data, len, bf);
        if (result.second <= 9)
            return -2;
        auto const* p = static_cast<std::uint8_t const*>(result.first);
        cb(ctx, p[8], p + 9, result.second - 9);
        return 0;
    }
    catch (std::exception const&)
    {
        return -1;
    }
}

// "nudb <NUDB_VERSION> boost <BOOST_VERSION> lz4 <LZ4_VERSION_STRING>"
char const*
sb_nudb_versions()
{
    static std::string const v = "nudb " + std::to_string(NUDB_VERSION) + " boost " +
        std::to_string(BOOST_VERSION) + " lz4 " + LZ4_VERSION_STRING;
    return v.c_str();
}

}  // extern "C"
