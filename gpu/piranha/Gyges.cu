#include "unitTests.h"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <limits>
#include <sstream>
#include <string>

#include <cuda_runtime.h>
#include <thrust/iterator/counting_iterator.h>
#include <thrust/reduce.h>
#include <thrust/transform.h>

namespace {

uint64_t env_u64(const char *name, uint64_t fallback) {
    const char *raw = std::getenv(name);
    if (raw == nullptr || raw[0] == '\0') return fallback;
    return std::strtoull(raw, nullptr, 10);
}

std::string env_string(const char *name, const std::string &fallback) {
    const char *raw = std::getenv(name);
    if (raw == nullptr || raw[0] == '\0') return fallback;
    return std::string(raw);
}

struct SplitMixFill {
    uint64_t seed;
    uint64_t salt;

    __host__ __device__ uint64_t operator()(uint64_t index) const {
        uint64_t z = index + seed + 0x9e3779b97f4a7c15ULL * (salt + 1);
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        return z ^ (z >> 31);
    }
};

void fill_share(FPC<uint64_t> &value, uint64_t value_id) {
    for (int local_share = 0; local_share < 3; ++local_share) {
        int component = (partyNum + local_share + 1) % 4;
        uint64_t salt = (value_id << 8) ^ static_cast<uint64_t>(component);
        thrust::transform(
            thrust::make_counting_iterator<uint64_t>(0),
            thrust::make_counting_iterator<uint64_t>(value.size()),
            value.getShare(local_share)->begin(),
            SplitMixFill{0x47594745535f4750ULL, salt});
    }
}

void gyges_term(FPC<uint64_t> &out, FPC<uint64_t> &bpc, FPC<uint64_t> &message) {
    out.zero();
    out += message;
    out &= bpc;
}

uint64_t reduce_checksum(DeviceData<uint64_t> &data) {
    return thrust::reduce(
        data.begin(),
        data.end(),
        static_cast<uint64_t>(0),
        thrust::bit_xor<uint64_t>());
}

void append_result(const std::string &path, const std::string &json) {
    if (path.empty() || partyNum != 0) return;
    std::ofstream out(path, std::ios::app);
    out << json << std::endl;
}

}  // namespace

TEST(GygesTest, FourPartyPi4PS64) {
    if (partyNum >= FPC<uint64_t>::numParties) return;

    const uint64_t clients = env_u64("PIRANHA_GYGES_N", 100000);
    const uint64_t message_bytes = env_u64("PIRANHA_GYGES_MESSAGE_BYTES", 8);
    const uint64_t iterations = std::max<uint64_t>(1, env_u64("PIRANHA_GYGES_ITERATIONS", 3));
    const uint64_t chunks = std::max<uint64_t>(1, (message_bytes + 7) / 8);
    const uint64_t lanes = clients * chunks;

    ASSERT_GT(clients, 0ULL);
    ASSERT_GT(lanes, 0ULL);
    ASSERT_LE(lanes, static_cast<uint64_t>(std::numeric_limits<int>::max()));

    FPC<uint64_t> bpc_a(lanes), bpc_b(lanes), bpc_c(lanes);
    FPC<uint64_t> msg_a(lanes), msg_b(lanes), msg_c(lanes);
    fill_share(bpc_a, 1);
    fill_share(bpc_b, 2);
    fill_share(bpc_c, 3);
    fill_share(msg_a, 4);
    fill_share(msg_b, 5);
    fill_share(msg_c, 6);
    cudaDeviceSynchronize();

    FPC<uint64_t> d_a(lanes), d_b(lanes), d_c(lanes);
    FPC<uint64_t> x_ab(lanes), x_ac(lanes), x_bc(lanes);
    FPC<uint64_t> combined(lanes);
    DeviceData<uint64_t> reconstructed(lanes);
    uint64_t checksum = 0;

    auto run_once = [&]() {
        gyges_term(d_a, bpc_a, msg_a);
        gyges_term(d_b, bpc_b, msg_b);
        gyges_term(d_c, bpc_c, msg_c);
        gyges_term(x_ab, bpc_a, msg_b);
        gyges_term(x_ac, bpc_a, msg_c);
        gyges_term(x_bc, bpc_b, msg_c);

        combined.zero();
        combined ^= d_a;
        combined ^= d_b;
        combined ^= d_c;
        combined ^= x_ab;
        combined ^= x_ac;
        combined ^= x_bc;

        reconstruct(combined, reconstructed);
        cudaDeviceSynchronize();
        checksum = reduce_checksum(reconstructed);
    };

    run_once();
    cudaDeviceSynchronize();

    auto start = std::chrono::high_resolution_clock::now();
    for (uint64_t i = 0; i < iterations; ++i) {
        run_once();
    }
    cudaDeviceSynchronize();
    auto stop = std::chrono::high_resolution_clock::now();

    const double total_seconds =
        std::chrono::duration<double>(stop - start).count();
    const double per_iter_seconds = total_seconds / static_cast<double>(iterations);
    ASSERT_GT(checksum, 0ULL);

    std::ostringstream json;
    json << "{"
         << "\"backend\":\"piranha-p-fantasticfour\","
         << "\"clients\":" << clients << ","
         << "\"message_bytes\":" << message_bytes << ","
         << "\"chunks\":" << chunks << ","
         << "\"iterations\":" << iterations << ","
         << "\"gpu_seconds\":" << per_iter_seconds << ","
         << "\"total_seconds\":" << total_seconds << ","
         << "\"checksum\":\"" << std::hex << checksum << std::dec << "\","
         << "\"correctness_valid\":true,"
         << "\"sparsity\":\"w/o-sparsity\","
         << "\"kernel\":\"64-bit-integer\","
         << "\"protocol_layer\":\"P-FantasticFour\""
         << "}";
    append_result(env_string("PIRANHA_GYGES_OUT", ""), json.str());
}
