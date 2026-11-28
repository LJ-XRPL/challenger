// RocksDB shim for storebench.
//
// Mirrors rippled's RocksDB node-store backend
// (src/libxrpl/nodestore/backend/RocksDBFactory.cpp, class RocksDBBackend):
// the option handling in sb_rocks_open follows the RocksDBBackend constructor
// line by line (cache_mb, filter_bits, open_files, file_size_mb,
// file_size_mult, bg_threads, high_threads, Snappy compression, block_size,
// universal_compaction, and the "hard_set" upgrades 256->1024 MB cache,
// 2000->8000 open files, 8->256 MB file size). A negative value means "key
// not present in [node_db]".
//
//   * storeBatch: one rocksdb::WriteBatch of Put(hash, EncodedBlob), written
//     with default WriteOptions (WAL on, no fsync) -- sync is a parameter so
//     the durable variant can be measured too.
//   * fetch: DB::Get with default ReadOptions, then DecodedBlob.
//   * RocksDB values are NOT passed through rippled's nodeobject codec (only
//     the NuDB backend uses it); RocksDB's own Snappy block compression is
//     used instead, exactly as in rippled.

#include <rocksdb/cache.h>
#include <rocksdb/convenience.h>
#include <rocksdb/db.h>
#include <rocksdb/env.h>
#include <rocksdb/filter_policy.h>
#include <rocksdb/options.h>
#include <rocksdb/slice.h>
#include <rocksdb/table.h>
#include <rocksdb/version.h>
#include <rocksdb/write_batch.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <exception>
#include <memory>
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

constexpr std::size_t
megabytes(std::size_t v)
{
    return v * 1024 * 1024;
}

}  // namespace

extern "C" {

struct sb_rocks_opts
{
    std::int32_t cache_mb;
    std::int32_t filter_bits;
    std::int32_t filter_full;
    std::int32_t open_files;
    std::int32_t file_size_mb;
    std::int32_t file_size_mult;
    std::int32_t bg_threads;
    std::int32_t high_threads;
    std::int32_t hard_set;
    std::int32_t universal_compaction;
    std::int32_t block_size;
};

struct sb_rocks
{
    std::unique_ptr<rocksdb::DB> db;
    rocksdb::Options options;
    std::string lastError;
    std::string scratch;
};

typedef void (*sb_data_cb)(void* ctx, std::uint8_t type, std::uint8_t const* data, std::size_t len);

sb_rocks*
sb_rocks_open(char const* path, int createIfMissing, sb_rocks_opts const* o, char* err, std::size_t errlen)
{
    try
    {
        auto h = std::make_unique<sb_rocks>();
        rocksdb::Options& options = h->options;
        rocksdb::BlockBasedTableOptions tableOptions;
        options.env = rocksdb::Env::Default();

        bool const hardSet = o->hard_set > 0;

        if (o->cache_mb >= 0)
        {
            auto size = o->cache_mb;
            if (!hardSet && size == 256)
                size = 1024;
            tableOptions.block_cache = rocksdb::NewLRUCache(megabytes(size));
        }

        if (o->filter_bits > 0)
        {
            bool const filterBlocks = o->filter_full <= 0;
            tableOptions.filter_policy.reset(rocksdb::NewBloomFilterPolicy(o->filter_bits, filterBlocks));
        }

        if (o->open_files >= 0)
        {
            options.max_open_files = o->open_files;
            if (!hardSet && options.max_open_files == 2000)
                options.max_open_files = 8000;
        }

        if (o->file_size_mb >= 0)
        {
            auto fileSizeMb = o->file_size_mb;
            if (!hardSet && fileSizeMb == 8)
                fileSizeMb = 256;
            options.target_file_size_base = megabytes(fileSizeMb);
            options.max_bytes_for_level_base = 5 * options.target_file_size_base;
            options.write_buffer_size = 2 * options.target_file_size_base;
        }

        if (o->file_size_mult >= 0)
            options.target_file_size_multiplier = o->file_size_mult;

        if (o->bg_threads >= 0)
            options.env->SetBackgroundThreads(o->bg_threads, rocksdb::Env::LOW);

        if (o->high_threads >= 0)
        {
            options.env->SetBackgroundThreads(o->high_threads, rocksdb::Env::HIGH);
            if (o->high_threads > 0)
                options.max_background_flushes = o->high_threads;
        }

        options.compression = rocksdb::kSnappyCompression;

        if (o->block_size >= 0)
            tableOptions.block_size = o->block_size;

        if (o->universal_compaction > 0)
        {
            options.compaction_style = rocksdb::kCompactionStyleUniversal;
            options.min_write_buffer_number_to_merge = 2;
            options.max_write_buffer_number = 6;
            options.write_buffer_size = 6 * options.target_file_size_base;
        }

        options.table_factory.reset(NewBlockBasedTableFactory(tableOptions));

        rocksdb::DB* localDb = nullptr;
        options.create_if_missing = createIfMissing != 0;
        rocksdb::Status const status = rocksdb::DB::Open(options, path, &localDb);
        if (!status.ok() || localDb == nullptr)
        {
            setErr(err, errlen, "Unable to open/create RocksDB: " + status.ToString());
            return nullptr;
        }
        h->db.reset(localDb);
        return h.release();
    }
    catch (std::exception const& e)
    {
        setErr(err, errlen, e.what());
        return nullptr;
    }
}

// One WriteBatch; value = EncodedBlob (8 zero bytes, type byte, payload).
// keys: n * 32 bytes. Returns 0 on success.
int
sb_rocks_write_batch(
    sb_rocks* h,
    std::size_t n,
    std::uint8_t const* keys,
    std::uint8_t const* types,
    std::uint8_t const* const* datas,
    std::size_t const* lens,
    int sync)
{
    try
    {
        rocksdb::WriteBatch wb;
        std::string& enc = h->scratch;
        for (std::size_t i = 0; i < n; ++i)
        {
            enc.assign(9, '\0');
            enc[8] = static_cast<char>(types[i]);
            enc.append(reinterpret_cast<char const*>(datas[i]), lens[i]);
            wb.Put(
                rocksdb::Slice(reinterpret_cast<char const*>(keys + 32 * i), 32),
                rocksdb::Slice(enc.data(), enc.size()));
        }
        rocksdb::WriteOptions options;
        options.sync = sync != 0;
        auto const ret = h->db->Write(options, &wb);
        if (!ret.ok())
        {
            h->lastError = "storeBatch failed: " + ret.ToString();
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
sb_rocks_get(sb_rocks* h, std::uint8_t const* key, sb_data_cb cb, void* ctx)
{
    try
    {
        rocksdb::ReadOptions const options;
        rocksdb::Slice const slice(reinterpret_cast<char const*>(key), 32);
        std::string string;
        rocksdb::Status const getStatus = h->db->Get(options, slice, &string);
        if (getStatus.ok())
        {
            if (string.size() <= 9)
                return -2;
            auto const* p = reinterpret_cast<std::uint8_t const*>(string.data());
            cb(ctx, p[8], p + 9, string.size() - 9);
            return 0;
        }
        if (getStatus.IsNotFound())
            return 1;
        h->lastError = getStatus.ToString();
        return getStatus.IsCorruption() ? -2 : -1;
    }
    catch (std::exception const& e)
    {
        h->lastError = e.what();
        return -1;
    }
}

// fsync the write-ahead log (the "one final sync").
int
sb_rocks_sync_wal(sb_rocks* h)
{
    auto const s = h->db->FlushWAL(true);
    if (!s.ok())
    {
        h->lastError = s.ToString();
        return -1;
    }
    return 0;
}

// Flush memtables and wait until background compaction is idle.
int
sb_rocks_flush_and_wait(sb_rocks* h)
{
    rocksdb::FlushOptions fo;
    fo.wait = true;
    auto s = h->db->Flush(fo);
    if (s.ok())
    {
        rocksdb::WaitForCompactOptions wo;
        s = h->db->WaitForCompact(wo);
    }
    if (!s.ok())
    {
        h->lastError = s.ToString();
        return -1;
    }
    return 0;
}

// Copies a DB property (e.g. "rocksdb.total-sst-files-size") into buf.
// Returns the full length, or -1 if the property is unknown.
long
sb_rocks_property(sb_rocks* h, char const* name, char* buf, std::size_t buflen)
{
    std::string v;
    if (!h->db->GetProperty(name, &v))
        return -1;
    if (buf != nullptr && buflen > 0)
        std::snprintf(buf, buflen, "%s", v.c_str());
    return static_cast<long>(v.size());
}

// Serialized effective options, for the report.
long
sb_rocks_options_string(sb_rocks* h, char* buf, std::size_t buflen)
{
    std::string s1, s2;
    rocksdb::ConfigOptions co;
    rocksdb::GetStringFromDBOptions(co, h->options, &s1);
    rocksdb::GetStringFromColumnFamilyOptions(co, h->options, &s2);
    std::string const all = s1 + " || " + s2;
    if (buf != nullptr && buflen > 0)
        std::snprintf(buf, buflen, "%s", all.c_str());
    return static_cast<long>(all.size());
}

int
sb_rocks_close(sb_rocks* h, char* err, std::size_t errlen)
{
    int rc = 0;
    try
    {
        if (h->db)
        {
            auto const s = h->db->Close();
            if (!s.ok())
            {
                setErr(err, errlen, s.ToString());
                rc = -1;
            }
            h->db.reset();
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
sb_rocks_last_error(sb_rocks* h)
{
    return h->lastError.c_str();
}

char const*
sb_rocks_version()
{
    static std::string const v = std::to_string(ROCKSDB_MAJOR) + "." + std::to_string(ROCKSDB_MINOR) + "." +
        std::to_string(ROCKSDB_PATCH);
    return v.c_str();
}

}  // extern "C"
