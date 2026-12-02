// php::Array API + php::fn array functions driven by a byte-coded op sequence: set/get/append/remove with
// int, string and float keys, slice with extreme offsets, array_fill, merge/search/keys/values.
#include "phpx_fuzz_common.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***) { phpx_fuzz_init(); return 0; }

static php::Variant value(FuzzedDataProvider &p) {
    switch (p.ConsumeIntegralInRange<int>(0, 4)) {
    case 0: return php::Variant((zend_long) p.ConsumeIntegral<int64_t>());
    case 1: return php::Variant(p.ConsumeFloatingPoint<double>());
    case 2: return php::Variant(p.ConsumeBool());
    case 3: return php::Variant();
    default: return php::Variant(phpx_fuzz_str(p, 32));
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzedDataProvider p(data, size);
    phpx_fuzz_run([&] {
        php::Array arr;
        int ops = 0;
        while (p.remaining_bytes() > 0 && ops++ < 256) {
            uint8_t op = p.ConsumeIntegral<uint8_t>();
            phpx_fuzz_run([&] {
                switch (op % 14) {
                case 0: arr.set((zend_ulong) p.ConsumeIntegral<uint64_t>(), value(p)); break;
                case 1: arr.set(phpx_fuzz_str(p, 32), value(p)); break;
                case 2: arr.set(value(p), value(p)); break;  // float/bool/null/string keys
                case 3: arr.append(value(p)); break;
                case 4: arr.get(value(p)); break;
                case 5: arr.del(value(p)); break;
                case 6: arr.slice(p.ConsumeIntegral<zend_long>(), p.ConsumeIntegral<zend_long>(), p.ConsumeBool()); break;
                case 7: {
                    zend_long start = p.ConsumeIntegral<zend_long>();
                    // count is bounded (array_fill allocates count elements); the start index is not
                    zend_long count = p.ConsumeIntegralInRange<zend_long>(-2, 4096);
                    php::Array f = php::fn::array_fill(start, count, value(p));
                    arr.merge(f);
                    break;
                }
                case 8: arr = php::fn::array_merge(arr, arr); if (arr.count() > 100000) arr = php::Array(); break;
                case 9: php::fn::array_search(value(p), arr, p.ConsumeBool()); break;
                case 10: php::fn::array_keys(arr); php::fn::array_values(arr); break;
                case 11: arr.offsetGet(value(p)); break;
                case 12: arr.sort(p.ConsumeBool()); break;
                default: php::fn::array_key_exists(value(p), arr); arr.isList(); break;
                }
            });
        }
        php::fn::json_encode(arr, PHP_JSON_PARTIAL_OUTPUT_ON_ERROR);
        arr.serialize();
    });
    return 0;
}
