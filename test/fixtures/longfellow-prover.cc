// SPDX-License-Identifier: MIT OR Apache-2.0
// Drives the upstream v0.9 prover for synthetic Send interoperability tests.
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string_view>
#include <vector>
#include "mdoc_zk.h"

std::vector<uint8_t> read_bytes(const char* path) {
    std::ifstream input(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

int main(int argc, char** argv) {
    if (argc != 9) {
        std::cerr << "usage: prover CIRCUIT MDOC TRANSCRIPT PKX PKY TIME NAMESPACE OUTPUT\n";
        return 2;
    }
    const auto circuit = read_bytes(argv[1]);
    const auto mdoc = read_bytes(argv[2]);
    const auto transcript = read_bytes(argv[3]);
    const auto* spec = find_zk_spec("longfellow-libzk-v1",
        "8d079211715200ff06c5109639245502bfe94aa869908d31176aae4016182121");
    RequestedAttribute claim{};
    std::string_view ns = argv[7], id = "age_over_18";
    if (ns.size() > sizeof(claim.namespace_id)) return 2;
    std::memcpy(claim.namespace_id, ns.data(), ns.size());
    std::memcpy(claim.id, id.data(), id.size());
    claim.namespace_len = ns.size();
    claim.id_len = id.size();
    claim.cbor_value[0] = 0xf5; // CBOR true
    claim.cbor_value_len = 1;
    uint8_t* proof = nullptr;
    size_t size = 0;
    const auto result = run_mdoc_prover(
        circuit.data(), circuit.size(), mdoc.data(), mdoc.size(), argv[4], argv[5],
        transcript.data(), transcript.size(), &claim, 1, argv[6], &proof, &size, spec);
    if (result != MDOC_PROVER_SUCCESS) {
        std::cerr << "Longfellow prover result " << result << '\n';
        return 1;
    }
    std::ofstream output(argv[8], std::ios::binary);
    output.write(reinterpret_cast<char*>(proof), size);
    std::free(proof);
    return output ? 0 : 1;
}
