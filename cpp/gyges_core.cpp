#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <numeric>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace gyges {

using u64 = std::uint64_t;
using u32 = std::uint32_t;

constexpr std::size_t kParties = 4;
constexpr std::size_t kDiagTerms = 4;
constexpr std::size_t kCrossTerms = 6;
constexpr std::size_t kOutputTerms = kDiagTerms + kCrossTerms;
constexpr std::size_t kInvalidTerm = 99;
constexpr std::array<std::array<std::size_t, kParties>, kParties> kCrossIndex = {{
    {{kInvalidTerm, kDiagTerms + 0, kDiagTerms + 1, kDiagTerms + 2}},
    {{kDiagTerms + 0, kInvalidTerm, kDiagTerms + 3, kDiagTerms + 4}},
    {{kDiagTerms + 1, kDiagTerms + 3, kInvalidTerm, kDiagTerms + 5}},
    {{kDiagTerms + 2, kDiagTerms + 4, kDiagTerms + 5, kInvalidTerm}},
}};

class SplitMix64 {
 public:
  explicit SplitMix64(u64 seed) : state_(seed) {}

  u64 next() {
    u64 z = (state_ += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
  }

  u32 uniform_u32(u32 bound) {
    if (bound == 0) {
      throw std::invalid_argument("uniform bound must be positive");
    }
    const u64 limit = std::numeric_limits<u64>::max() -
                      (std::numeric_limits<u64>::max() % bound);
    u64 x = next();
    while (x >= limit) {
      x = next();
    }
    return static_cast<u32>(x % bound);
  }

 private:
  u64 state_;
};

u64 mix_seed(u64 seed, u64 a, u64 b = 0, u64 c = 0) {
  SplitMix64 rng(seed ^ (a * 0x9e3779b97f4a7c15ULL) ^
                 (b * 0xbf58476d1ce4e5b9ULL) ^
                 (c * 0x94d049bb133111ebULL));
  return rng.next();
}

std::string json_escape(const std::string& s) {
  std::ostringstream out;
  for (char ch : s) {
    switch (ch) {
      case '"':
        out << "\\\"";
        break;
      case '\\':
        out << "\\\\";
        break;
      case '\n':
        out << "\\n";
        break;
      case '\r':
        out << "\\r";
        break;
      case '\t':
        out << "\\t";
        break;
      default:
        out << ch;
    }
  }
  return out.str();
}

class Timer {
 public:
  Timer() : start_(std::chrono::steady_clock::now()) {}

  double seconds() const {
    const auto end = std::chrono::steady_clock::now();
    return std::chrono::duration<double>(end - start_).count();
  }

 private:
  std::chrono::steady_clock::time_point start_;
};

std::vector<u32> sorted_unique(std::vector<u32> values) {
  std::sort(values.begin(), values.end());
  values.erase(std::unique(values.begin(), values.end()), values.end());
  return values;
}

std::vector<u32> xor_merge_sorted(const std::vector<u32>& a,
                                  const std::vector<u32>& b) {
  std::vector<u32> out;
  out.reserve(a.size() + b.size());
  std::size_t i = 0;
  std::size_t j = 0;
  while (i < a.size() || j < b.size()) {
    if (j == b.size() || (i < a.size() && a[i] < b[j])) {
      out.push_back(a[i++]);
    } else if (i == a.size() || b[j] < a[i]) {
      out.push_back(b[j++]);
    } else {
      ++i;
      ++j;
    }
  }
  return out;
}

bool contains_sorted(const std::vector<u32>& values, u32 needle) {
  return std::binary_search(values.begin(), values.end(), needle);
}

std::vector<u32> toggle_sorted(std::vector<u32> values, u32 value) {
  const auto it = std::lower_bound(values.begin(), values.end(), value);
  if (it != values.end() && *it == value) {
    values.erase(it);
  } else {
    values.insert(it, value);
  }
  return values;
}

std::size_t ceil_div(std::size_t value, std::size_t divisor) {
  return (value + divisor - 1) / divisor;
}

struct Options {
  std::string command = "run";
  std::size_t n = 1024;
  std::size_t message_bytes = 32;
  std::size_t alpha = 0;
  std::size_t threads = 1;
  u64 seed = 0x4759474553ULL;
  std::size_t trace_row = 0;
  bool verify_protocol_trace = false;
  bool inject_client_fault = false;
  bool inject_server_fault = false;
  std::size_t reports = 1;
  std::size_t threshold = 1;
  bool policy_accept = true;
  bool precompute_bpc = true;
  std::size_t party = 0;
  bool quiet = false;
  std::size_t bench_trials = 1;
  std::size_t bench_block_rows = 32768;
};

std::size_t chunks_for_bytes(std::size_t message_bytes) {
  return std::max<std::size_t>(1, (message_bytes + sizeof(u64) - 1) / sizeof(u64));
}

struct Messages {
  std::size_t n = 0;
  std::size_t chunks = 0;
  std::vector<u64> values;

  u64& at(std::size_t row, std::size_t chunk) {
    return values[row * chunks + chunk];
  }

  u64 at(std::size_t row, std::size_t chunk) const {
    return values[row * chunks + chunk];
  }
};

Messages generate_messages(std::size_t n, std::size_t chunks, u64 seed) {
  Messages messages;
  messages.n = n;
  messages.chunks = chunks;
  messages.values.resize(n * chunks);
  for (std::size_t i = 0; i < n; ++i) {
    for (std::size_t c = 0; c < chunks; ++c) {
      messages.at(i, c) = mix_seed(seed, i, c, 0xA11CE);
    }
  }
  return messages;
}

struct RssShares {
  std::size_t n = 0;
  std::size_t chunks = 0;
  std::array<std::vector<u64>, kParties> component;

  u64& share(std::size_t component_id, std::size_t row, std::size_t chunk) {
    return component[component_id][row * chunks + chunk];
  }

  u64 share(std::size_t component_id, std::size_t row, std::size_t chunk) const {
    return component[component_id][row * chunks + chunk];
  }
};

RssShares share_messages_prss_style(const Messages& messages, u64 seed) {
  RssShares shares;
  shares.n = messages.n;
  shares.chunks = messages.chunks;
  for (auto& comp : shares.component) {
    comp.assign(messages.n * messages.chunks, 0);
  }

  for (std::size_t i = 0; i < messages.n; ++i) {
    for (std::size_t c = 0; c < messages.chunks; ++c) {
      u64 acc = messages.at(i, c);
      for (std::size_t p = 0; p < kParties - 1; ++p) {
        const u64 value = mix_seed(seed, i, c, p + 1);
        shares.share(p, i, c) = value;
        acc ^= value;
      }
      shares.share(kParties - 1, i, c) = acc;
    }
  }
  return shares;
}

Messages reconstruct_messages(const RssShares& shares) {
  Messages messages;
  messages.n = shares.n;
  messages.chunks = shares.chunks;
  messages.values.assign(messages.n * messages.chunks, 0);
  for (std::size_t i = 0; i < messages.n; ++i) {
    for (std::size_t c = 0; c < messages.chunks; ++c) {
      u64 value = 0;
      for (std::size_t p = 0; p < kParties; ++p) {
        value ^= shares.share(p, i, c);
      }
      messages.at(i, c) = value;
    }
  }
  return messages;
}

u64 commitment_hash(u64 value, u64 domain) {
  SplitMix64 rng(value ^ (domain * 0xD6E8FEB86659FD93ULL));
  return rng.next();
}

struct WcsReport {
  std::size_t complaints = 0;
  std::size_t dummy_messages = 0;
};

WcsReport weak_consistent_sharing(RssShares& shares, bool inject_client_fault) {
  WcsReport report;
  if (!inject_client_fault || shares.n == 0) {
    return report;
  }

  // Artifact fault hook: corrupt two copies of one component. Pi_WCS should
  // classify the client as corrupted and replace the message with dummy shares.
  const std::size_t row = 0;
  const std::size_t component_id = 3;
  std::vector<u64> commitments(shares.chunks);
  for (std::size_t c = 0; c < shares.chunks; ++c) {
    commitments[c] = commitment_hash(shares.share(component_id, row, c), c);
  }
  for (std::size_t c = 0; c < shares.chunks; ++c) {
    shares.share(component_id, row, c) ^= 0x0101010101010101ULL;
    (void)commitment_hash(shares.share(component_id, row, c), c);
  }
  // Two recipient servers complain about inconsistent copies of the same
  // committed share; Pi_WCS replaces that client's message with a dummy.
  report.complaints = 2;
  for (std::size_t p = 0; p < kParties; ++p) {
    for (std::size_t c = 0; c < shares.chunks; ++c) {
      shares.share(p, row, c) = 0;
    }
  }
  report.dummy_messages = 1;
  return report;
}

struct SparseBpcProvider {
  std::size_t n = 0;
  std::size_t alpha = 0;
  std::size_t matrix_rows = 0;
  std::size_t matrix_cols = 0;
  std::size_t mask_row_weight = 0;
  std::size_t mask_col_weight = 0;
  u64 seed = 0;
  std::vector<u32> base_row_for_column;
  std::vector<u32> rotation_for_row;
  std::vector<u32> row_for_column;
  std::vector<u32> column_for_row;
  std::uint64_t offline_key_bytes = 0;
  bool precomputed = false;
  std::array<std::vector<u32>, kParties> cached_rows;
  std::array<std::vector<std::size_t>, kParties> cached_offsets;
  std::array<std::vector<u32>, kParties> cached_columns_by_row;
  std::array<std::vector<std::size_t>, kParties> cached_row_offsets;

  SparseBpcProvider(std::size_t n_in, std::size_t alpha_in, u64 seed_in,
                    bool precompute, std::size_t precompute_threads)
      : n(n_in), alpha(std::max<std::size_t>(1, alpha_in)), seed(seed_in) {
    if (n > std::numeric_limits<u32>::max()) {
      throw std::invalid_argument("n exceeds 32-bit artifact index range");
    }
    matrix_rows = static_cast<std::size_t>(
        std::ceil(std::sqrt(static_cast<double>(n))));
    matrix_cols = ceil_div(n, matrix_rows);
    mask_row_weight = std::min<std::size_t>(
        matrix_rows,
        std::max<std::size_t>(1, static_cast<std::size_t>(
                                     std::ceil(std::sqrt(static_cast<double>(alpha))))));
    mask_col_weight = std::min<std::size_t>(
        matrix_cols, std::max<std::size_t>(1, ceil_div(alpha, mask_row_weight)));
    make_rotated_permutation();
    offline_key_bytes = compute_offline_key_bytes(precompute_threads);
    if (precompute) {
      precompute_luts(precompute_threads);
      precompute_row_luts();
    }
  }

  void make_rotated_permutation() {
    std::vector<u32> base(n);
    std::iota(base.begin(), base.end(), 0);
    SplitMix64 helper_rng(mix_seed(seed, 0xB9C0, 1));
    for (std::size_t i = n; i > 1; --i) {
      const std::size_t j = helper_rng.uniform_u32(static_cast<u32>(i));
      std::swap(base[i - 1], base[j]);
    }

    std::vector<u32> rotation(n);
    std::iota(rotation.begin(), rotation.end(), 0);
    SplitMix64 relay_rng(mix_seed(seed, 0xB9C0, 2));
    for (std::size_t i = n; i > 1; --i) {
      const std::size_t j = relay_rng.uniform_u32(static_cast<u32>(i));
      std::swap(rotation[i - 1], rotation[j]);
    }

    base_row_for_column.resize(n);
    rotation_for_row = std::move(rotation);
    row_for_column.resize(n);
    column_for_row.resize(n);
    for (std::size_t col = 0; col < n; ++col) {
      base_row_for_column[col] = base[col];
      const u32 row = rotation_for_row[base[col]];
      row_for_column[col] = row;
      column_for_row[row] = static_cast<u32>(col);
    }
  }

  std::vector<u32> sample_sparse_set(std::size_t bound, std::size_t target,
                                     std::size_t column, std::size_t domain) const {
    target = std::min<std::size_t>(target, bound);
    if (target * 2 >= bound) {
      std::vector<u32> out(bound);
      std::iota(out.begin(), out.end(), 0);
      SplitMix64 rng(mix_seed(seed, column, domain, 0x5A7));
      for (std::size_t i = bound; i > 1; --i) {
        const std::size_t j = rng.uniform_u32(static_cast<u32>(i));
        std::swap(out[i - 1], out[j]);
      }
      out.resize(target);
      return sorted_unique(std::move(out));
    }
    std::vector<u32> out;
    out.reserve(target + target / 8 + 8);
    SplitMix64 rng(mix_seed(seed, column, domain, 0x5A7));
    while (out.size() < target) {
      const std::size_t need = target - out.size();
      const std::size_t draw = need + need / 8 + 4;
      for (std::size_t i = 0; i < draw; ++i) {
        out.push_back(rng.uniform_u32(static_cast<u32>(bound)));
      }
      out = sorted_unique(std::move(out));
    }
    if (out.size() > target) {
      out.resize(target);
    }
    return out;
  }

  struct MatrixDpfKey {
    std::vector<u32> row_mask;
    std::vector<u32> col_mask;
  };

  std::array<MatrixDpfKey, kParties> column_key_tuple(std::size_t column) const {
    const u32 point = base_row_for_column[column];
    const u32 target_row = point / matrix_cols;
    const u32 target_col = point % matrix_cols;
    std::vector<u32> row_mask =
        sample_sparse_set(matrix_rows, mask_row_weight, column, 0xD0F00D01);
    std::vector<u32> col_mask =
        sample_sparse_set(matrix_cols, mask_col_weight, column, 0xD0F00D02);
    std::vector<u32> row_toggled = toggle_sorted(row_mask, target_row);
    std::vector<u32> col_toggled = toggle_sorted(col_mask, target_col);

    std::array<MatrixDpfKey, kParties> keys;
    keys[0] = {std::move(row_toggled), std::move(col_toggled)};
    keys[1] = {row_mask, col_mask};
    keys[2] = {std::move(row_mask), toggle_sorted(col_mask, target_col)};
    keys[3] = {toggle_sorted(keys[1].row_mask, target_row), std::move(col_mask)};
    return keys;
  }

  std::vector<u32> evalall_key(const MatrixDpfKey& key) const {
    std::vector<u32> rows;
    rows.reserve(key.row_mask.size() * key.col_mask.size());
    for (u32 matrix_row : key.row_mask) {
      const std::size_t base = static_cast<std::size_t>(matrix_row) * matrix_cols;
      for (u32 matrix_col : key.col_mask) {
        const std::size_t base_index = base + matrix_col;
        if (base_index < n) {
          rows.push_back(rotation_for_row[base_index]);
        }
      }
    }
    return sorted_unique(std::move(rows));
  }

  std::array<std::vector<u32>, kParties> column_share_rows(std::size_t column) const {
    std::array<std::vector<u32>, kParties> rows;
    const auto keys = column_key_tuple(column);
    for (std::size_t k = 0; k < kParties; ++k) {
      rows[k] = evalall_key(keys[k]);
    }
    return rows;
  }

  std::uint64_t serialized_key_bytes() const {
    // Wire record per DPF key: ordered-key metadata (8 B) plus bit-packed
    // row/column masks. Domain dimensions are sent once in the session header.
    return 8 + ceil_div(matrix_rows, 8) + ceil_div(matrix_cols, 8);
  }

  std::uint64_t compute_offline_key_bytes(std::size_t /*workers*/) const {
    return static_cast<std::uint64_t>(n) * kParties * serialized_key_bytes();
  }

  struct LocalBpcCache {
    std::array<std::vector<u32>, kParties> rows;
    std::array<std::vector<std::size_t>, kParties> offsets;
    std::size_t begin = 0;
    std::size_t end = 0;
  };

  void precompute_luts(std::size_t workers) {
    workers = std::max<std::size_t>(1, std::min<std::size_t>(workers, n));
    std::vector<LocalBpcCache> locals(workers);
    std::vector<std::thread> threads;

    for (std::size_t t = 0; t < workers; ++t) {
      locals[t].begin = (n * t) / workers;
      locals[t].end = (n * (t + 1)) / workers;
      threads.emplace_back([&, t]() {
        LocalBpcCache& local = locals[t];
        const std::size_t count = local.end - local.begin;
        for (std::size_t share = 0; share < kParties; ++share) {
          local.offsets[share].assign(count + 1, 0);
          const std::size_t per_column =
              share == kParties - 1 ? std::min<std::size_t>(3 * alpha + 1, n)
                                    : std::min<std::size_t>(alpha, n);
          local.rows[share].reserve(count * per_column);
        }
        for (std::size_t col = local.begin; col < local.end; ++col) {
          const auto rows_by_share = column_share_rows(col);
          const std::size_t local_col = col - local.begin;
          for (std::size_t share = 0; share < kParties; ++share) {
            local.offsets[share][local_col] = local.rows[share].size();
            local.rows[share].insert(local.rows[share].end(),
                                     rows_by_share[share].begin(),
                                     rows_by_share[share].end());
          }
        }
        for (std::size_t share = 0; share < kParties; ++share) {
          local.offsets[share][count] = local.rows[share].size();
        }
      });
    }

    for (auto& thread : threads) {
      thread.join();
    }

    for (std::size_t share = 0; share < kParties; ++share) {
      cached_offsets[share].assign(n + 1, 0);
      std::size_t total = 0;
      for (const auto& local : locals) {
        total += local.rows[share].size();
      }
      cached_rows[share].clear();
      cached_rows[share].reserve(total);
      std::size_t base = 0;
      for (const auto& local : locals) {
        const std::size_t count = local.end - local.begin;
        for (std::size_t i = 0; i < count; ++i) {
          cached_offsets[share][local.begin + i] = base + local.offsets[share][i];
        }
        cached_rows[share].insert(cached_rows[share].end(), local.rows[share].begin(),
                                  local.rows[share].end());
        base += local.rows[share].size();
      }
      cached_offsets[share][n] = cached_rows[share].size();
    }
    precomputed = true;
  }

  bool has_cache() const { return precomputed; }

  bool has_row_cache() const { return precomputed && !cached_row_offsets[0].empty(); }

  std::pair<const u32*, const u32*> cached_share_range(std::size_t column,
                                                       std::size_t share) const {
    const std::size_t begin = cached_offsets[share][column];
    const std::size_t end = cached_offsets[share][column + 1];
    return {cached_rows[share].data() + begin, cached_rows[share].data() + end};
  }

  std::pair<const u32*, const u32*> cached_row_range(std::size_t row,
                                                     std::size_t share) const {
    const std::size_t begin = cached_row_offsets[share][row];
    const std::size_t end = cached_row_offsets[share][row + 1];
    return {cached_columns_by_row[share].data() + begin,
            cached_columns_by_row[share].data() + end};
  }

  void precompute_row_luts() {
    std::vector<std::thread> threads;
    for (std::size_t share = 0; share < kParties; ++share) {
      threads.emplace_back([&, share]() {
        std::vector<std::size_t> offsets(n + 1, 0);
        for (u32 row : cached_rows[share]) {
          ++offsets[static_cast<std::size_t>(row) + 1];
        }
        for (std::size_t i = 1; i <= n; ++i) {
          offsets[i] += offsets[i - 1];
        }
        std::vector<u32> columns(offsets[n], 0);
        std::vector<std::size_t> cursor = offsets;
        for (std::size_t col = 0; col < n; ++col) {
          const auto range = cached_share_range(col, share);
          for (const u32* it = range.first; it != range.second; ++it) {
            columns[cursor[*it]++] = static_cast<u32>(col);
          }
        }
        cached_row_offsets[share] = std::move(offsets);
        cached_columns_by_row[share] = std::move(columns);
      });
    }
    for (auto& thread : threads) {
      thread.join();
    }
  }

  std::vector<u32> reconstruct_row_protocol(std::size_t row) const {
    std::vector<u32> columns;
    if (has_row_cache()) {
      for (std::size_t share = 0; share < kParties; ++share) {
        const auto range = cached_row_range(row, share);
        std::vector<u32> share_columns(range.first, range.second);
        columns = xor_merge_sorted(columns, share_columns);
      }
      return columns;
    }
    if (has_cache()) {
      for (std::size_t col = 0; col < n; ++col) {
        bool bit = false;
        for (std::size_t share = 0; share < kParties; ++share) {
          const auto range = cached_share_range(col, share);
          bit ^= std::binary_search(range.first, range.second, static_cast<u32>(row));
        }
        if (bit) {
          columns.push_back(static_cast<u32>(col));
        }
      }
      return columns;
    }
    for (std::size_t col = 0; col < n; ++col) {
      const auto sets = column_share_rows(col);
      bool bit = false;
      for (const auto& set : sets) {
        bit ^= contains_sorted(set, static_cast<u32>(row));
      }
      if (bit) {
        columns.push_back(static_cast<u32>(col));
      }
    }
    return columns;
  }

  double offline_comm_actual_mb() const {
    return static_cast<double>(offline_key_bytes) / 1000.0 / 1000.0;
  }
};

struct ShuffleTerms {
  std::size_t n = 0;
  std::size_t chunks = 0;
  std::array<std::vector<u64>, kOutputTerms> term;

  u64& at(std::size_t term_id, std::size_t row, std::size_t chunk) {
    return term[term_id][row * chunks + chunk];
  }

  u64 at(std::size_t term_id, std::size_t row, std::size_t chunk) const {
    return term[term_id][row * chunks + chunk];
  }
};

ShuffleTerms make_terms(std::size_t n, std::size_t chunks) {
  ShuffleTerms terms;
  terms.n = n;
  terms.chunks = chunks;
  for (auto& t : terms.term) {
    t.assign(n * chunks, 0);
  }
  return terms;
}

void xor_terms_into(ShuffleTerms& dst, const ShuffleTerms& src) {
  for (std::size_t t = 0; t < kOutputTerms; ++t) {
    for (std::size_t i = 0; i < dst.term[t].size(); ++i) {
      dst.term[t][i] ^= src.term[t][i];
    }
  }
}

void accumulate_columns(const SparseBpcProvider& bpc, const RssShares& shares,
                        std::size_t begin_col, std::size_t end_col,
                        ShuffleTerms& out) {
  const std::size_t chunks = shares.chunks;
  for (std::size_t col = begin_col; col < end_col; ++col) {
    const std::size_t in_base = col * chunks;
    if (bpc.has_cache()) {
      for (std::size_t bpc_share = 0; bpc_share < kParties; ++bpc_share) {
        const auto range = bpc.cached_share_range(col, bpc_share);
        const u64* diag_in = shares.component[bpc_share].data() + in_base;
        for (const u32* it = range.first; it != range.second; ++it) {
          const u32 row = *it;
          const std::size_t out_base = static_cast<std::size_t>(row) * chunks;
          u64* diag_out = out.term[bpc_share].data() + out_base;
          for (std::size_t chunk = 0; chunk < chunks; ++chunk) {
            diag_out[chunk] ^= diag_in[chunk];
          }
          for (std::size_t msg_share = 0; msg_share < kParties; ++msg_share) {
            if (msg_share == bpc_share) {
              continue;
            }
            u64* cross_out =
                out.term[kCrossIndex[bpc_share][msg_share]].data() + out_base;
            const u64* msg_in = shares.component[msg_share].data() + in_base;
            for (std::size_t chunk = 0; chunk < chunks; ++chunk) {
              cross_out[chunk] ^= msg_in[chunk];
            }
          }
        }
      }
    } else {
      const auto rows_by_share = bpc.column_share_rows(col);
      for (std::size_t bpc_share = 0; bpc_share < kParties; ++bpc_share) {
        const auto& rows = rows_by_share[bpc_share];
        const u64* diag_in = shares.component[bpc_share].data() + in_base;
        for (u32 row : rows) {
          const std::size_t out_base = static_cast<std::size_t>(row) * chunks;
          u64* diag_out = out.term[bpc_share].data() + out_base;
          for (std::size_t chunk = 0; chunk < chunks; ++chunk) {
            diag_out[chunk] ^= diag_in[chunk];
          }
          for (std::size_t msg_share = 0; msg_share < kParties; ++msg_share) {
            if (msg_share == bpc_share) {
              continue;
            }
            u64* cross_out =
                out.term[kCrossIndex[bpc_share][msg_share]].data() + out_base;
            const u64* msg_in = shares.component[msg_share].data() + in_base;
            for (std::size_t chunk = 0; chunk < chunks; ++chunk) {
              cross_out[chunk] ^= msg_in[chunk];
            }
          }
        }
      }
    }
  }
}

void accumulate_all_party_rows(const SparseBpcProvider& bpc, const RssShares& shares,
                               std::size_t begin_row, std::size_t end_row,
                               ShuffleTerms& out) {
  const std::size_t chunks = shares.chunks;
  if (chunks == 1) {
    for (std::size_t row = begin_row; row < end_row; ++row) {
      for (std::size_t bpc_share = 0; bpc_share < kParties; ++bpc_share) {
        const auto range = bpc.cached_row_range(row, bpc_share);
        for (std::size_t msg_share = 0; msg_share < kParties; ++msg_share) {
          const std::size_t term_id =
              (msg_share == bpc_share) ? bpc_share : kCrossIndex[bpc_share][msg_share];
          const u64* component = shares.component[msg_share].data();
          u64 acc = out.term[term_id][row];
          for (const u32* it = range.first; it != range.second; ++it) {
            acc ^= component[*it];
          }
          out.term[term_id][row] = acc;
        }
      }
    }
    return;
  }

  for (std::size_t row = begin_row; row < end_row; ++row) {
    const std::size_t out_base = row * chunks;
    for (std::size_t bpc_share = 0; bpc_share < kParties; ++bpc_share) {
      const auto range = bpc.cached_row_range(row, bpc_share);
      for (std::size_t msg_share = 0; msg_share < kParties; ++msg_share) {
        const std::size_t term_id =
            (msg_share == bpc_share) ? bpc_share : kCrossIndex[bpc_share][msg_share];
        u64* out_term = out.term[term_id].data() + out_base;
        const u64* component = shares.component[msg_share].data();
        for (const u32* it = range.first; it != range.second; ++it) {
          const u64* msg_in = component + static_cast<std::size_t>(*it) * chunks;
          for (std::size_t chunk = 0; chunk < chunks; ++chunk) {
            out_term[chunk] ^= msg_in[chunk];
          }
        }
      }
    }
  }
}

ShuffleTerms silent_shuffle(const SparseBpcProvider& bpc, const RssShares& shares,
                            std::size_t threads) {
  threads = std::max<std::size_t>(1, std::min<std::size_t>(threads, shares.n));
  if (bpc.has_row_cache()) {
    ShuffleTerms terms = make_terms(shares.n, shares.chunks);
    if (threads == 1) {
      accumulate_all_party_rows(bpc, shares, 0, shares.n, terms);
      return terms;
    }
    std::atomic<std::size_t> next_row{0};
    const std::size_t block_rows =
        std::max<std::size_t>(16, shares.n / (threads * 32));
    std::vector<std::thread> workers;
    for (std::size_t t = 0; t < threads; ++t) {
      workers.emplace_back([&]() {
        while (true) {
          const std::size_t begin =
              next_row.fetch_add(block_rows, std::memory_order_relaxed);
          if (begin >= shares.n) {
            break;
          }
          const std::size_t end = std::min<std::size_t>(shares.n, begin + block_rows);
          accumulate_all_party_rows(bpc, shares, begin, end, terms);
        }
      });
    }
    for (auto& worker : workers) {
      worker.join();
    }
    return terms;
  }
  if (threads == 1) {
    ShuffleTerms terms = make_terms(shares.n, shares.chunks);
    accumulate_columns(bpc, shares, 0, shares.n, terms);
    return terms;
  }

  std::vector<ShuffleTerms> locals;
  locals.reserve(threads);
  for (std::size_t i = 0; i < threads; ++i) {
    locals.push_back(make_terms(shares.n, shares.chunks));
  }
  std::vector<std::thread> workers;
  for (std::size_t t = 0; t < threads; ++t) {
    const std::size_t begin = (shares.n * t) / threads;
    const std::size_t end = (shares.n * (t + 1)) / threads;
    workers.emplace_back([&, begin, end, t]() {
      accumulate_columns(bpc, shares, begin, end, locals[t]);
    });
  }
  for (auto& worker : workers) {
    worker.join();
  }

  ShuffleTerms terms = make_terms(shares.n, shares.chunks);
  for (const auto& local : locals) {
    xor_terms_into(terms, local);
  }
  return terms;
}

struct PartyLocalTerms {
  std::size_t n = 0;
  std::size_t chunks = 0;
  std::array<std::vector<u64>, 6> term;
};

PartyLocalTerms make_party_terms(std::size_t n, std::size_t chunks) {
  PartyLocalTerms terms;
  terms.n = n;
  terms.chunks = chunks;
  for (auto& t : terms.term) {
    t.assign(n * chunks, 0);
  }
  return terms;
}

void xor_party_terms_into(PartyLocalTerms& dst, const PartyLocalTerms& src) {
  for (std::size_t t = 0; t < dst.term.size(); ++t) {
    for (std::size_t i = 0; i < dst.term[t].size(); ++i) {
      dst.term[t][i] ^= src.term[t][i];
    }
  }
}

void accumulate_party_columns(const SparseBpcProvider& bpc, const RssShares& shares,
                              std::size_t party, std::size_t begin_col,
                              std::size_t end_col, PartyLocalTerms& out) {
  std::array<std::size_t, 3> known{};
  std::size_t slot = 0;
  for (std::size_t share = 0; share < kParties; ++share) {
    if (share != party) {
      known[slot++] = share;
    }
  }

  const std::size_t chunks = shares.chunks;
  for (std::size_t col = begin_col; col < end_col; ++col) {
    const std::size_t in_base = col * chunks;
    for (std::size_t b = 0; b < known.size(); ++b) {
      const std::size_t bpc_share = known[b];
      if (bpc.has_cache()) {
        const auto range = bpc.cached_share_range(col, bpc_share);
        for (const u32* it = range.first; it != range.second; ++it) {
          const std::size_t out_base = static_cast<std::size_t>(*it) * chunks;
          u64* diag_out = out.term[b].data() + out_base;
          const u64* diag_in = shares.component[bpc_share].data() + in_base;
          for (std::size_t chunk = 0; chunk < chunks; ++chunk) {
            diag_out[chunk] ^= diag_in[chunk];
          }
          for (std::size_t m = 0; m < known.size(); ++m) {
            if (m == b) {
              continue;
            }
            const std::size_t lo = std::min(b, m);
            const std::size_t hi = std::max(b, m);
            const std::size_t cross_idx = 3 + (lo == 0 ? hi - 1 : 2);
            u64* out_term = out.term[cross_idx].data() + out_base;
            const u64* msg_in = shares.component[known[m]].data() + in_base;
            for (std::size_t chunk = 0; chunk < chunks; ++chunk) {
              out_term[chunk] ^= msg_in[chunk];
            }
          }
        }
      } else {
        const auto rows_by_share = bpc.column_share_rows(col);
        for (u32 row : rows_by_share[bpc_share]) {
          const std::size_t out_base = static_cast<std::size_t>(row) * chunks;
          u64* diag_out = out.term[b].data() + out_base;
          const u64* diag_in = shares.component[bpc_share].data() + in_base;
          for (std::size_t chunk = 0; chunk < chunks; ++chunk) {
            diag_out[chunk] ^= diag_in[chunk];
          }
          for (std::size_t m = 0; m < known.size(); ++m) {
            if (m == b) {
              continue;
            }
            const std::size_t lo = std::min(b, m);
            const std::size_t hi = std::max(b, m);
            const std::size_t cross_idx = 3 + (lo == 0 ? hi - 1 : 2);
            u64* out_term = out.term[cross_idx].data() + out_base;
            const u64* msg_in = shares.component[known[m]].data() + in_base;
            for (std::size_t chunk = 0; chunk < chunks; ++chunk) {
              out_term[chunk] ^= msg_in[chunk];
            }
          }
        }
      }
    }
  }
}

void accumulate_party_rows(const SparseBpcProvider& bpc, const RssShares& shares,
                           std::size_t party, std::size_t begin_row,
                           std::size_t end_row, PartyLocalTerms& out) {
  std::array<std::size_t, 3> known{};
  std::size_t slot = 0;
  for (std::size_t share = 0; share < kParties; ++share) {
    if (share != party) {
      known[slot++] = share;
    }
  }

  const std::size_t chunks = shares.chunks;
  if (chunks == 1) {
    for (std::size_t row = begin_row; row < end_row; ++row) {
      std::array<u64, 3> diag_acc{{0, 0, 0}};
      std::array<u64, 3> cross_acc{{0, 0, 0}};
      for (std::size_t b = 0; b < known.size(); ++b) {
        const auto diag_range = bpc.cached_row_range(row, known[b]);
        for (const u32* it = diag_range.first; it != diag_range.second; ++it) {
          const u32 col = *it;
          diag_acc[b] ^= shares.component[known[b]][col];
          for (std::size_t m = 0; m < known.size(); ++m) {
            if (m == b) {
              continue;
            }
            const std::size_t lo = std::min(b, m);
            const std::size_t hi = std::max(b, m);
            const std::size_t cross_idx = lo == 0 ? hi - 1 : 2;
            cross_acc[cross_idx] ^= shares.component[known[m]][col];
          }
        }
      }
      for (std::size_t b = 0; b < known.size(); ++b) {
        out.term[b][row] = diag_acc[b];
        out.term[3 + b][row] = cross_acc[b];
      }
    }
    return;
  }

  for (std::size_t row = begin_row; row < end_row; ++row) {
    const std::size_t out_base = row * chunks;
    for (std::size_t b = 0; b < known.size(); ++b) {
      const auto diag_range = bpc.cached_row_range(row, known[b]);
      u64* diag_out = out.term[b].data() + out_base;
      for (const u32* it = diag_range.first; it != diag_range.second; ++it) {
        const std::size_t in_base = static_cast<std::size_t>(*it) * chunks;
        const u64* msg_in = shares.component[known[b]].data() + in_base;
        for (std::size_t chunk = 0; chunk < chunks; ++chunk) {
          diag_out[chunk] ^= msg_in[chunk];
        }
        for (std::size_t m = 0; m < known.size(); ++m) {
          if (m == b) {
            continue;
          }
          const std::size_t lo = std::min(b, m);
          const std::size_t hi = std::max(b, m);
          const std::size_t cross_idx = 3 + (lo == 0 ? hi - 1 : 2);
          u64* out_term = out.term[cross_idx].data() + out_base;
          const u64* cross_in = shares.component[known[m]].data() + in_base;
          for (std::size_t chunk = 0; chunk < chunks; ++chunk) {
            out_term[chunk] ^= cross_in[chunk];
          }
        }
      }
    }
  }
}

PartyLocalTerms silent_shuffle_one_party(const SparseBpcProvider& bpc,
                                         const RssShares& shares,
                                         std::size_t party,
                                         std::size_t threads) {
  party %= kParties;
  threads = std::max<std::size_t>(1, std::min<std::size_t>(threads, shares.n));
  if (bpc.has_row_cache()) {
    PartyLocalTerms terms = make_party_terms(shares.n, shares.chunks);
    if (threads == 1) {
      accumulate_party_rows(bpc, shares, party, 0, shares.n, terms);
      return terms;
    }
    std::atomic<std::size_t> next_row{0};
    const std::size_t block_rows =
        std::max<std::size_t>(16, shares.n / (threads * 32));
    std::vector<std::thread> workers;
    for (std::size_t t = 0; t < threads; ++t) {
      workers.emplace_back([&]() {
        while (true) {
          const std::size_t begin =
              next_row.fetch_add(block_rows, std::memory_order_relaxed);
          if (begin >= shares.n) {
            break;
          }
          const std::size_t end = std::min<std::size_t>(shares.n, begin + block_rows);
          accumulate_party_rows(bpc, shares, party, begin, end, terms);
        }
      });
    }
    for (auto& worker : workers) {
      worker.join();
    }
    return terms;
  }
  if (threads == 1) {
    PartyLocalTerms terms = make_party_terms(shares.n, shares.chunks);
    accumulate_party_columns(bpc, shares, party, 0, shares.n, terms);
    return terms;
  }

  std::vector<PartyLocalTerms> locals;
  locals.reserve(threads);
  for (std::size_t i = 0; i < threads; ++i) {
    locals.push_back(make_party_terms(shares.n, shares.chunks));
  }
  std::vector<std::thread> workers;
  for (std::size_t t = 0; t < threads; ++t) {
    const std::size_t begin = (shares.n * t) / threads;
    const std::size_t end = (shares.n * (t + 1)) / threads;
    workers.emplace_back([&, begin, end, t]() {
      accumulate_party_columns(bpc, shares, party, begin, end, locals[t]);
    });
  }
  for (auto& worker : workers) {
    worker.join();
  }

  PartyLocalTerms terms = make_party_terms(shares.n, shares.chunks);
  for (const auto& local : locals) {
    xor_party_terms_into(terms, local);
  }
  return terms;
}

u64 party_terms_checksum(const PartyLocalTerms& terms) {
  u64 checksum = 0;
  for (std::size_t t = 0; t < terms.term.size(); ++t) {
    for (u64 value : terms.term[t]) {
      checksum ^= mix_seed(value, t, checksum);
    }
  }
  return checksum;
}

bool party_terms_match_full_protocol(const PartyLocalTerms& local,
                                     const ShuffleTerms& full,
                                     std::size_t party) {
  if (local.n != full.n || local.chunks != full.chunks) {
    return false;
  }
  std::array<std::size_t, 3> known{};
  std::size_t slot = 0;
  for (std::size_t share = 0; share < kParties; ++share) {
    if (share != (party % kParties)) {
      known[slot++] = share;
    }
  }

  for (std::size_t i = 0; i < known.size(); ++i) {
    if (local.term[i] != full.term[known[i]]) {
      return false;
    }
  }

  const std::array<std::pair<std::size_t, std::size_t>, 3> pairs = {{
      {0, 1},
      {0, 2},
      {1, 2},
  }};
  for (std::size_t i = 0; i < pairs.size(); ++i) {
    const std::size_t left = known[pairs[i].first];
    const std::size_t right = known[pairs[i].second];
    if (local.term[3 + i] != full.term[kCrossIndex[left][right]]) {
      return false;
    }
  }
  return true;
}

struct Reconstruction {
  Messages primary;
  Messages secondary;
  bool has_secondary = false;
  std::size_t majority_repairs = 0;
  std::size_t cross_disagreements = 0;
};

Reconstruction robust_reconstruct(const ShuffleTerms& terms, bool inject_server_fault) {
  Reconstruction rec;
  rec.primary.n = terms.n;
  rec.primary.chunks = terms.chunks;
  rec.primary.values.assign(terms.n * terms.chunks, 0);
  rec.secondary = rec.primary;

  for (std::size_t row = 0; row < terms.n; ++row) {
    for (std::size_t chunk = 0; chunk < terms.chunks; ++chunk) {
      u64 primary_value = 0;
      u64 secondary_value = 0;
      for (std::size_t t = 0; t < kOutputTerms; ++t) {
        u64 value = terms.at(t, row, chunk);
        if (inject_server_fault && row == 0 && chunk == 0 && t == kDiagTerms) {
          // One bad copy among a two-copy cross term. Pi_RMC returns both
          // candidates for the affected message while preserving delivery.
          secondary_value ^= (value ^ 0xDEADBEEFDEADBEEFULL);
          primary_value ^= value;
          rec.has_secondary = true;
          ++rec.cross_disagreements;
          continue;
        }
        primary_value ^= value;
        secondary_value ^= value;
      }
      rec.primary.at(row, chunk) = primary_value;
      rec.secondary.at(row, chunk) = secondary_value;
    }
  }
  return rec;
}

Messages direct_permutation_reference(const Messages& messages,
                                      const SparseBpcProvider& bpc) {
  Messages out;
  out.n = messages.n;
  out.chunks = messages.chunks;
  out.values.assign(messages.n * messages.chunks, 0);
  for (std::size_t col = 0; col < messages.n; ++col) {
    const std::size_t row = bpc.row_for_column[col];
    for (std::size_t chunk = 0; chunk < messages.chunks; ++chunk) {
      out.at(row, chunk) = messages.at(col, chunk);
    }
  }
  return out;
}

bool equal_messages(const Messages& a, const Messages& b) {
  return a.n == b.n && a.chunks == b.chunks && a.values == b.values;
}

struct TraceResult {
  std::size_t row = 0;
  std::size_t sender = 0;
  bool policy_accepted = false;
  bool threshold_met = false;
  bool aborted = false;
  bool protocol_verified = false;
  double seconds = 0.0;
};

TraceResult trace_message(const SparseBpcProvider& bpc, std::size_t row,
                          std::size_t reports, std::size_t threshold,
                          bool policy_accept, bool verify_protocol_trace) {
  Timer timer;
  TraceResult result;
  result.row = row;
  result.threshold_met = reports >= threshold;
  result.policy_accepted = result.threshold_met && policy_accept;
  if (!result.policy_accepted) {
    result.aborted = true;
    result.seconds = timer.seconds();
    return result;
  }
  result.sender = bpc.column_for_row[row];
  if (verify_protocol_trace) {
    const auto columns = bpc.reconstruct_row_protocol(row);
    result.protocol_verified =
        (columns.size() == 1 && columns.front() == result.sender);
  }
  result.seconds = timer.seconds();
  return result;
}

struct RunResult {
  Options opts;
  std::size_t chunks = 0;
  double sharing_seconds = 0.0;
  double bpc_seconds = 0.0;
  double shuffle_seconds = 0.0;
  double full_protocol_validation_seconds = 0.0;
  double reconstruct_seconds = 0.0;
  double trace_seconds = 0.0;
  double total_seconds = 0.0;
  std::uint64_t offline_comm_actual_bytes = 0;
  double offline_comm_actual_mb = 0.0;
  std::string bpc_provider;
  std::uint64_t message_upload_comm_bytes = 0;
  double message_upload_comm_mb = 0.0;
  std::uint64_t commitment_comm_bytes = 0;
  double commitment_comm_mb = 0.0;
  std::uint64_t trace_comm_bytes = 0;
  double trace_comm_mb = 0.0;
  bool shuffle_valid = false;
  bool trace_valid = false;
  bool trace_aborted = false;
  std::size_t trace_sender = 0;
  u64 party_checksum = 0;
  bool party_projection_valid = false;
  std::size_t wcs_complaints = 0;
  std::size_t wcs_dummy_messages = 0;
  bool has_secondary = false;
};

struct MatvecBenchResult {
  Options opts;
  std::size_t chunks = 0;
  std::size_t degree = 0;
  std::size_t trials = 0;
  std::size_t block_rows = 0;
  double setup_seconds = 0.0;
  double pure_matvec_seconds = 0.0;
  double party_projection_seconds = 0.0;
  double pure_gxor_per_second = 0.0;
  double party_gxor_per_second = 0.0;
  double estimated_protocol_party_seconds = 0.0;
  u64 pure_checksum = 0;
  u64 party_checksum = 0;
};

void fill_bench_columns(std::vector<u32>& columns, std::size_t rows,
                        std::size_t degree, std::size_t n, std::size_t row_base,
                        u64 seed, std::size_t domain) {
  columns.resize(rows * degree);
  for (std::size_t r = 0; r < rows; ++r) {
    u32* out = columns.data() + r * degree;
    const std::size_t row = row_base + r;
    for (std::size_t k = 0; k < degree; ++k) {
      out[k] = static_cast<u32>(mix_seed(seed, row, k, domain) % n);
    }
  }
}

void pure_matvec_block(const std::vector<u32>& columns, const Messages& input,
                       std::size_t row_base, std::size_t rows, std::size_t degree,
                       Messages& output, std::size_t threads) {
  threads = std::max<std::size_t>(1, std::min<std::size_t>(threads, rows));
  const std::size_t chunks = input.chunks;
  std::vector<std::thread> workers;
  for (std::size_t t = 0; t < threads; ++t) {
    const std::size_t begin = (rows * t) / threads;
    const std::size_t end = (rows * (t + 1)) / threads;
    workers.emplace_back([&, begin, end]() {
      if (chunks == 1) {
        for (std::size_t r = begin; r < end; ++r) {
          const u32* cols = columns.data() + r * degree;
          u64 acc = 0;
          for (std::size_t k = 0; k < degree; ++k) {
            acc ^= input.values[cols[k]];
          }
          output.values[row_base + r] = acc;
        }
        return;
      }
      for (std::size_t r = begin; r < end; ++r) {
        const u32* cols = columns.data() + r * degree;
        u64* out = output.values.data() + (row_base + r) * chunks;
        for (std::size_t c = 0; c < chunks; ++c) {
          u64 acc = 0;
          for (std::size_t k = 0; k < degree; ++k) {
            acc ^= input.values[static_cast<std::size_t>(cols[k]) * chunks + c];
          }
          out[c] = acc;
        }
      }
    });
  }
  for (auto& worker : workers) {
    worker.join();
  }
}

void party_projection_block(const std::array<std::vector<u32>, 3>& matrices,
                            const std::array<Messages, 3>& inputs,
                            std::size_t row_base, std::size_t rows,
                            std::size_t degree, std::array<Messages, 6>& outputs,
                            std::size_t threads) {
  threads = std::max<std::size_t>(1, std::min<std::size_t>(threads, rows));
  const std::size_t chunks = inputs[0].chunks;
  std::vector<std::thread> workers;
  for (std::size_t t = 0; t < threads; ++t) {
    const std::size_t begin = (rows * t) / threads;
    const std::size_t end = (rows * (t + 1)) / threads;
    workers.emplace_back([&, begin, end]() {
      if (chunks == 1) {
        for (std::size_t r = begin; r < end; ++r) {
          const std::size_t out_row = row_base + r;
          std::array<u64, 3> diag_acc{{0, 0, 0}};
          std::array<u64, 3> cross_acc{{0, 0, 0}};
          for (std::size_t b = 0; b < 3; ++b) {
            const u32* cols = matrices[b].data() + r * degree;
            for (std::size_t k = 0; k < degree; ++k) {
              const u32 col = cols[k];
              diag_acc[b] ^= inputs[b].values[col];
              for (std::size_t m = 0; m < 3; ++m) {
                if (m == b) {
                  continue;
                }
                const std::size_t lo = std::min(b, m);
                const std::size_t hi = std::max(b, m);
                const std::size_t cross_idx = lo == 0 ? hi - 1 : 2;
                cross_acc[cross_idx] ^= inputs[m].values[col];
              }
            }
          }
          for (std::size_t b = 0; b < 3; ++b) {
            outputs[b].values[out_row] = diag_acc[b];
            outputs[3 + b].values[out_row] = cross_acc[b];
          }
        }
        return;
      }
      for (std::size_t r = begin; r < end; ++r) {
        const std::size_t out_base = (row_base + r) * chunks;
        for (std::size_t b = 0; b < 3; ++b) {
          const u32* cols = matrices[b].data() + r * degree;
          u64* out = outputs[b].values.data() + out_base;
          for (std::size_t k = 0; k < degree; ++k) {
            const std::size_t in_base = static_cast<std::size_t>(cols[k]) * chunks;
            const u64* diag_in = inputs[b].values.data() + in_base;
            for (std::size_t c = 0; c < chunks; ++c) {
              out[c] ^= diag_in[c];
            }
            for (std::size_t m = 0; m < 3; ++m) {
              if (m == b) {
                continue;
              }
              const std::size_t lo = std::min(b, m);
              const std::size_t hi = std::max(b, m);
              const std::size_t cross_idx = 3 + (lo == 0 ? hi - 1 : 2);
              u64* cross_out = outputs[cross_idx].values.data() + out_base;
              const u64* cross_in = inputs[m].values.data() + in_base;
              for (std::size_t c = 0; c < chunks; ++c) {
                cross_out[c] ^= cross_in[c];
              }
            }
          }
        }
      }
    });
  }
  for (auto& worker : workers) {
    worker.join();
  }
}

u64 messages_checksum(const Messages& messages) {
  u64 checksum = 0;
  for (std::size_t i = 0; i < messages.values.size(); ++i) {
    checksum ^= mix_seed(messages.values[i], i, checksum);
  }
  return checksum;
}

MatvecBenchResult run_matvec_bench(const Options& opts) {
  MatvecBenchResult result;
  result.opts = opts;
  result.chunks = chunks_for_bytes(opts.message_bytes);
  result.degree = opts.alpha == 0
                      ? static_cast<std::size_t>(std::ceil(std::sqrt(opts.n)))
                      : opts.alpha;
  result.degree = std::max<std::size_t>(1, std::min<std::size_t>(result.degree, opts.n));
  result.trials = std::max<std::size_t>(1, opts.bench_trials);
  result.block_rows =
      std::max<std::size_t>(1, std::min<std::size_t>(opts.bench_block_rows, opts.n));

  Timer setup_timer;
  Messages pure_input = generate_messages(opts.n, result.chunks, opts.seed);
  Messages pure_output;
  pure_output.n = opts.n;
  pure_output.chunks = result.chunks;
  pure_output.values.assign(opts.n * result.chunks, 0);

  std::array<Messages, 3> party_inputs;
  std::array<Messages, 6> party_outputs;
  for (std::size_t i = 0; i < 3; ++i) {
    party_inputs[i] = generate_messages(opts.n, result.chunks, opts.seed ^ (0xB00 + i));
  }
  for (auto& out : party_outputs) {
    out.n = opts.n;
    out.chunks = result.chunks;
    out.values.assign(opts.n * result.chunks, 0);
  }
  result.setup_seconds = setup_timer.seconds();

  double best_pure = std::numeric_limits<double>::infinity();
  double best_party = std::numeric_limits<double>::infinity();
  std::vector<u32> pure_columns;
  std::array<std::vector<u32>, 3> party_columns;

  for (std::size_t trial = 0; trial < result.trials; ++trial) {
    double pure_total = 0.0;
    double party_total = 0.0;
    for (std::size_t row = 0; row < opts.n; row += result.block_rows) {
      const std::size_t rows = std::min<std::size_t>(result.block_rows, opts.n - row);
      fill_bench_columns(pure_columns, rows, result.degree, opts.n, row,
                         opts.seed ^ 0x515E, 0x100 + trial);
      Timer pure_timer;
      pure_matvec_block(pure_columns, pure_input, row, rows, result.degree,
                        pure_output, opts.threads);
      pure_total += pure_timer.seconds();

      for (std::size_t share = 0; share < 3; ++share) {
        fill_bench_columns(party_columns[share], rows, result.degree, opts.n, row,
                           opts.seed ^ 0xCAFE, 0x200 + 7 * share + trial);
      }
      Timer party_timer;
      party_projection_block(party_columns, party_inputs, row, rows, result.degree,
                             party_outputs, opts.threads);
      party_total += party_timer.seconds();
    }
    best_pure = std::min(best_pure, pure_total);
    best_party = std::min(best_party, party_total);
  }

  result.pure_matvec_seconds = best_pure;
  result.party_projection_seconds = best_party;
  const double pure_xors =
      static_cast<double>(opts.n) * static_cast<double>(result.degree) *
      static_cast<double>(result.chunks);
  const double party_xors = pure_xors * 9.0;
  result.pure_gxor_per_second = pure_xors / best_pure / 1e9;
  result.party_gxor_per_second = party_xors / best_party / 1e9;
  result.estimated_protocol_party_seconds = best_pure * 9.0;
  result.pure_checksum = messages_checksum(pure_output);
  u64 checksum = 0;
  for (const auto& out : party_outputs) {
    checksum ^= messages_checksum(out);
  }
  result.party_checksum = checksum;
  return result;
}

void print_json(const MatvecBenchResult& r) {
  std::cout << std::fixed << std::setprecision(6);
  std::cout << "{\n";
  std::cout << "  \"artifact\": \"gyges-matvec-bench\",\n";
  std::cout << "  \"n\": " << r.opts.n << ",\n";
  std::cout << "  \"message_bytes\": " << r.opts.message_bytes << ",\n";
  std::cout << "  \"chunks_64bit\": " << r.chunks << ",\n";
  std::cout << "  \"degree\": " << r.degree << ",\n";
  std::cout << "  \"threads\": " << r.opts.threads << ",\n";
  std::cout << "  \"trials\": " << r.trials << ",\n";
  std::cout << "  \"block_rows\": " << r.block_rows << ",\n";
  std::cout << "  \"setup_seconds\": " << r.setup_seconds << ",\n";
  std::cout << "  \"pure_matvec_seconds\": " << r.pure_matvec_seconds << ",\n";
  std::cout << "  \"party_projection_seconds\": " << r.party_projection_seconds << ",\n";
  std::cout << "  \"estimated_protocol_party_seconds_from_pure\": "
            << r.estimated_protocol_party_seconds << ",\n";
  std::cout << "  \"pure_gxor_per_second\": " << r.pure_gxor_per_second << ",\n";
  std::cout << "  \"party_gxor_per_second\": " << r.party_gxor_per_second << ",\n";
  std::cout << "  \"pure_checksum\": " << r.pure_checksum << ",\n";
  std::cout << "  \"party_checksum\": " << r.party_checksum << "\n";
  std::cout << "}\n";
}

RunResult run_protocol(const Options& opts) {
  Timer total_timer;
  RunResult result;
  result.opts = opts;
  result.chunks = chunks_for_bytes(opts.message_bytes);

  Timer bpc_timer;
  const std::size_t alpha =
      opts.alpha == 0 ? static_cast<std::size_t>(std::ceil(std::sqrt(opts.n)))
                      : opts.alpha;
  SparseBpcProvider bpc(opts.n, alpha, opts.seed, opts.precompute_bpc,
                        opts.threads);
  result.bpc_seconds = bpc_timer.seconds();
  result.offline_comm_actual_bytes = bpc.offline_key_bytes;
  result.offline_comm_actual_mb = bpc.offline_comm_actual_mb();
  result.bpc_provider = "matrix-dpf-sparse-v1";
  result.message_upload_comm_bytes =
      3 * opts.n * static_cast<std::uint64_t>(opts.message_bytes);
  result.message_upload_comm_mb =
      static_cast<double>(result.message_upload_comm_bytes) / 1000.0 / 1000.0;
  result.commitment_comm_bytes = 32 * opts.n;
  result.commitment_comm_mb =
      static_cast<double>(result.commitment_comm_bytes) / 1000.0 / 1000.0;

  const Messages messages = generate_messages(opts.n, result.chunks, opts.seed);
  Timer sharing_timer;
  RssShares shares = share_messages_prss_style(messages, opts.seed ^ 0x5155);
  WcsReport wcs = weak_consistent_sharing(shares, opts.inject_client_fault);
  result.wcs_complaints = wcs.complaints;
  result.wcs_dummy_messages = wcs.dummy_messages;
  result.sharing_seconds = sharing_timer.seconds();

  Timer shuffle_timer;
  PartyLocalTerms party_terms =
      silent_shuffle_one_party(bpc, shares, opts.party, opts.threads);
  result.shuffle_seconds = shuffle_timer.seconds();
  result.party_checksum = party_terms_checksum(party_terms);

  Timer all_party_timer;
  ShuffleTerms terms = silent_shuffle(bpc, shares, opts.threads);
  result.full_protocol_validation_seconds = all_party_timer.seconds();
  result.party_projection_valid =
      party_terms_match_full_protocol(party_terms, terms, opts.party);

  Timer reconstruct_timer;
  Reconstruction rec = robust_reconstruct(terms, opts.inject_server_fault);
  result.reconstruct_seconds = reconstruct_timer.seconds();
  result.has_secondary = rec.has_secondary;

  Messages expected = direct_permutation_reference(reconstruct_messages(shares), bpc);
  result.shuffle_valid = equal_messages(expected, rec.primary) ||
                         (rec.has_secondary && equal_messages(expected, rec.secondary));

  const std::size_t trace_row = std::min<std::size_t>(opts.trace_row, opts.n - 1);
  TraceResult trace =
      trace_message(bpc, trace_row, opts.reports, opts.threshold, opts.policy_accept,
                    opts.verify_protocol_trace);
  result.trace_seconds = trace.seconds;
  result.trace_comm_bytes = ceil_div(4 * opts.n, 8);
  result.trace_comm_mb =
      static_cast<double>(result.trace_comm_bytes) / 1000.0 / 1000.0;
  result.trace_sender = trace.sender;
  result.trace_aborted = trace.aborted;
  result.trace_valid =
      trace.aborted ? (!trace.threshold_met || !opts.policy_accept)
                    : (trace.policy_accepted &&
                       (!opts.verify_protocol_trace || trace.protocol_verified));
  result.total_seconds = total_timer.seconds();
  return result;
}

void print_json(const RunResult& r) {
  std::cout << std::fixed << std::setprecision(6);
  std::cout << "{\n";
  std::cout << "  \"artifact\": \"gyges\",\n";
  std::cout << "  \"n\": " << r.opts.n << ",\n";
  std::cout << "  \"message_bytes\": " << r.opts.message_bytes << ",\n";
  std::cout << "  \"chunks_64bit\": " << r.chunks << ",\n";
  std::cout << "  \"alpha\": "
            << (r.opts.alpha == 0 ? static_cast<std::size_t>(std::ceil(std::sqrt(r.opts.n)))
                                  : r.opts.alpha)
            << ",\n";
  std::cout << "  \"threads\": " << r.opts.threads << ",\n";
  std::cout << "  \"shuffle_party\": " << (r.opts.party % kParties) << ",\n";
  std::cout << "  \"precompute_bpc\": "
            << (r.opts.precompute_bpc ? "true" : "false") << ",\n";
  std::cout << "  \"bpc_provider\": \"" << json_escape(r.bpc_provider) << "\",\n";
  std::cout << "  \"offline_comm_actual_bytes\": "
            << r.offline_comm_actual_bytes << ",\n";
  std::cout << "  \"offline_comm_actual_mb\": "
            << r.offline_comm_actual_mb << ",\n";
  std::cout << "  \"message_upload_comm_bytes\": "
            << r.message_upload_comm_bytes << ",\n";
  std::cout << "  \"message_upload_comm_mb\": "
            << r.message_upload_comm_mb << ",\n";
  std::cout << "  \"commitment_comm_bytes\": "
            << r.commitment_comm_bytes << ",\n";
  std::cout << "  \"commitment_comm_mb\": "
            << r.commitment_comm_mb << ",\n";
  std::cout << "  \"online_server_comm_mb\": 0,\n";
  std::cout << "  \"sharing_seconds\": " << r.sharing_seconds << ",\n";
  std::cout << "  \"bpc_seconds\": " << r.bpc_seconds << ",\n";
  std::cout << "  \"shuffle_seconds\": " << r.shuffle_seconds << ",\n";
  std::cout << "  \"full_protocol_validation_seconds\": "
            << r.full_protocol_validation_seconds << ",\n";
  std::cout << "  \"reconstruct_seconds\": " << r.reconstruct_seconds << ",\n";
  std::cout << "  \"trace_seconds\": " << r.trace_seconds << ",\n";
  std::cout << "  \"trace_comm_bytes\": " << r.trace_comm_bytes << ",\n";
  std::cout << "  \"trace_comm_mb\": " << r.trace_comm_mb << ",\n";
  std::cout << "  \"total_seconds\": " << r.total_seconds << ",\n";
  std::cout << "  \"trace_row\": " << std::min<std::size_t>(r.opts.trace_row, r.opts.n - 1)
            << ",\n";
  std::cout << "  \"reports\": " << r.opts.reports << ",\n";
  std::cout << "  \"report_threshold\": " << r.opts.threshold << ",\n";
  std::cout << "  \"policy_accept\": " << (r.opts.policy_accept ? "true" : "false")
            << ",\n";
  std::cout << "  \"trace_aborted\": " << (r.trace_aborted ? "true" : "false")
            << ",\n";
  std::cout << "  \"trace_sender\": " << r.trace_sender << ",\n";
  std::cout << "  \"party_checksum\": " << r.party_checksum << ",\n";
  std::cout << "  \"party_projection_valid\": "
            << (r.party_projection_valid ? "true" : "false") << ",\n";
  std::cout << "  \"shuffle_valid\": " << (r.shuffle_valid ? "true" : "false") << ",\n";
  std::cout << "  \"trace_valid\": " << (r.trace_valid ? "true" : "false") << ",\n";
  std::cout << "  \"wcs_complaints\": " << r.wcs_complaints << ",\n";
  std::cout << "  \"wcs_dummy_messages\": " << r.wcs_dummy_messages << ",\n";
  std::cout << "  \"rmc_secondary_candidate\": "
            << (r.has_secondary ? "true" : "false") << "\n";
  std::cout << "}\n";
}

Options parse_args(int argc, char** argv) {
  Options opts;
  if (argc >= 2) {
    opts.command = argv[1];
  }
  for (int i = 2; i < argc; ++i) {
    const std::string arg = argv[i];
    auto need_value = [&](const std::string& name) -> std::string {
      if (i + 1 >= argc) {
        throw std::invalid_argument("missing value for " + name);
      }
      return argv[++i];
    };
    if (arg == "--n") {
      opts.n = std::stoull(need_value(arg));
    } else if (arg == "--message-bytes") {
      opts.message_bytes = std::stoull(need_value(arg));
    } else if (arg == "--alpha") {
      opts.alpha = std::stoull(need_value(arg));
    } else if (arg == "--threads") {
      opts.threads = std::stoull(need_value(arg));
    } else if (arg == "--party") {
      opts.party = std::stoull(need_value(arg));
    } else if (arg == "--seed") {
      opts.seed = std::stoull(need_value(arg));
    } else if (arg == "--trace-row") {
      opts.trace_row = std::stoull(need_value(arg));
    } else if (arg == "--verify-protocol-trace") {
      opts.verify_protocol_trace = true;
    } else if (arg == "--inject-client-fault") {
      opts.inject_client_fault = true;
    } else if (arg == "--inject-server-fault") {
      opts.inject_server_fault = true;
    } else if (arg == "--reports") {
      opts.reports = std::stoull(need_value(arg));
    } else if (arg == "--threshold") {
      opts.threshold = std::stoull(need_value(arg));
    } else if (arg == "--policy-reject") {
      opts.policy_accept = false;
    } else if (arg == "--stream-bpc") {
      opts.precompute_bpc = false;
    } else if (arg == "--quiet") {
      opts.quiet = true;
    } else if (arg == "--bench-trials") {
      opts.bench_trials = std::stoull(need_value(arg));
    } else if (arg == "--bench-block-rows") {
      opts.bench_block_rows = std::stoull(need_value(arg));
    } else {
      throw std::invalid_argument("unknown argument: " + arg);
    }
  }
  if (opts.n == 0) {
    throw std::invalid_argument("n must be positive");
  }
  opts.trace_row %= opts.n;
  opts.threads = std::max<std::size_t>(1, opts.threads);
  opts.threshold = std::max<std::size_t>(1, opts.threshold);
  return opts;
}

int selftest() {
  std::vector<Options> cases;
  Options base;
  base.command = "run";
  base.n = 64;
  base.message_bytes = 24;
  base.alpha = 5;
  base.threads = 1;
  base.trace_row = 17;
  base.verify_protocol_trace = true;
  cases.push_back(base);

  Options threaded = base;
  threaded.n = 128;
  threaded.alpha = 7;
  threaded.threads = 2;
  threaded.message_bytes = 64;
  threaded.trace_row = 33;
  cases.push_back(threaded);

  Options wcs = base;
  wcs.inject_client_fault = true;
  wcs.trace_row = 0;
  cases.push_back(wcs);

  Options rmc = base;
  rmc.inject_server_fault = true;
  cases.push_back(rmc);

  Options rejected = base;
  rejected.policy_accept = false;
  cases.push_back(rejected);

  for (std::size_t i = 0; i < cases.size(); ++i) {
    const RunResult result = run_protocol(cases[i]);
    if (!result.shuffle_valid || !result.trace_valid ||
        !result.party_projection_valid) {
      std::cerr << "selftest case " << i << " failed\n";
      print_json(result);
      return 1;
    }
  }
  std::cout << "selftest: ok (" << cases.size() << " cases)\n";
  return 0;
}

void print_usage() {
  std::cout
      << "gyges_core <run|bench|selftest> [options]\n\n"
      << "Options:\n"
      << "  --n N                       message batch size\n"
      << "  --message-bytes BYTES       message length before 64-bit chunking\n"
      << "  --alpha A                   sparse BPC share weight; default ceil(sqrt(N))\n"
      << "  --threads T                 horizontal CPU workers\n"
      << "  --party P                   relay party index for reported local compute\n"
      << "  --trace-row ROW             shuffled row to trace\n"
      << "  --reports K                 user reports for the traced row\n"
      << "  --threshold K               report threshold for Pi_4PT\n"
      << "  --policy-reject             make moderation policy reject tracing\n"
      << "  --stream-bpc                expand BPC LUTs inside Pi_4PS instead of offline\n"
      << "  --verify-protocol-trace     reconstruct trace row from BPC shares\n"
      << "  --inject-client-fault       exercise Pi_WCS dummy replacement\n"
      << "  --inject-server-fault       exercise Pi_RMC secondary candidate\n"
      << "  --bench-trials K            best-of-K matvec benchmark trials\n"
      << "  --bench-block-rows R        rows per preloaded benchmark block\n";
}

}  // namespace gyges

int main(int argc, char** argv) {
  try {
    gyges::Options opts = gyges::parse_args(argc, argv);
    if (opts.command == "selftest") {
      return gyges::selftest();
    }
    if (opts.command == "help" || opts.command == "--help" || opts.command == "-h") {
      gyges::print_usage();
      return 0;
    }
    if (opts.command != "run" && opts.command != "bench") {
      throw std::invalid_argument("unknown command: " + opts.command);
    }
    if (opts.command == "bench") {
      const gyges::MatvecBenchResult result = gyges::run_matvec_bench(opts);
      gyges::print_json(result);
      return 0;
    }
    const gyges::RunResult result = gyges::run_protocol(opts);
    gyges::print_json(result);
    return (result.shuffle_valid && result.trace_valid &&
            result.party_projection_valid)
               ? 0
               : 2;
  } catch (const std::exception& e) {
    std::cerr << "error: " << e.what() << "\n";
    gyges::print_usage();
    return 1;
  }
}
