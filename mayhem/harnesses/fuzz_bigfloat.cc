// php::BigFloat (MPFR-backed): string constructors, arithmetic and conversions.
#include "phpx_fuzz_common.h"
#include "phpx_big_float.h"
using php::BigFloat; using php::Variant;

extern "C" int LLVMFuzzerInitialize(int *, char ***) { phpx_fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzedDataProvider p(data, size);
    uint8_t op = p.ConsumeIntegral<uint8_t>();
    php::String s1 = phpx_fuzz_str(p, 200);
    std::string rest = p.ConsumeRemainingBytesAsString();
    php::String s2(rest.data(), rest.size());
    phpx_fuzz_run([&] {
        Variant a = BigFloat::newInstance(Variant(s1));
        Variant b = (op & 0x80) ? Variant(s2) : BigFloat::newInstance(Variant(s2));
        Variant r;
        switch (op % 10) {
        case 0: r = BigFloat::add(a, b); break;
        case 1: r = BigFloat::sub(a, b); break;
        case 2: r = BigFloat::mul(a, b); break;
        case 3: r = BigFloat::div(a, b); break;
        case 4: r = BigFloat::neg(a); break;
        case 5: r = BigFloat::cmp(a, b); break;
        case 6: r = BigFloat::abs(a); break;
        case 7: r = BigFloat::sqrt(a); break;
        case 8: r = BigFloat::newInstance(Variant(s2)); break;
        default: r = BigFloat::toString(a); break;
        }
        phpx_fuzz_run([&] { BigFloat::toString(a); BigFloat::toInt(a); BigFloat::toFloat(a); BigFloat::toBool(a); });
        phpx_fuzz_run([&] { r.toString(); });
    });
    return 0;
}
