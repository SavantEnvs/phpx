// Variant operators, comparisons and casts (phpx_operator.h / variant.cc) on two values decoded from
// JSON fragments (null/bool/int/float/string/array).
#include "phpx_fuzz_common.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***) { phpx_fuzz_init(); return 0; }

static php::Variant decode(FuzzedDataProvider &p) {
    uint8_t kind = p.ConsumeIntegral<uint8_t>();
    php::String s = phpx_fuzz_str(p, 128);
    if (kind & 1) return php::Variant(s);
    return php::fn::json_decode(s, true);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzedDataProvider p(data, size);
    uint8_t op = p.ConsumeIntegral<uint8_t>();
    phpx_fuzz_run([&] {
        php::Variant a = decode(p);
        php::Variant b = decode(p);
        switch (op % 16) {
        case 0: a + b; break;
        case 1: a - b; break;
        case 2: a * b; break;
        case 3: a / b; break;
        case 4: a % b; break;
        case 5: php::concat(a, b); break;
        case 6: a.equals(b); a.equals(b, true); break;
        case 7: a.same(b); php::same(a, b); php::equals(a, b); break;
        case 8: (void) (a < b); (void) (a > b); break;
        case 9: (void) (a <= b); (void) (a >= b); break;
        case 10: { php::Variant c = a; c++; c--; c.toString(); break; }
        case 11: a.toInt(); a.toFloat(); a.toBool(); break;
        case 12: a.toString(); a.toArray(); break;
        case 13: a + (zend_long) p.ConsumeIntegral<int64_t>(); break;
        case 14: a * p.ConsumeFloatingPoint<double>(); break;
        default: a << b; a >> b; a & b; php::toArray(a); a.isNumeric(); break;
        }
    });
    return 0;
}
