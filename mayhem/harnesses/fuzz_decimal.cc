// php::Decimal (bundled mpdecimal): string constructor, arithmetic, rounding and conversions.
#include "phpx_fuzz_common.h"
#include "phpx_decimal.h"
using php::Decimal; using php::Variant;

extern "C" int LLVMFuzzerInitialize(int *, char ***) { phpx_fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzedDataProvider p(data, size);
    uint8_t op = p.ConsumeIntegral<uint8_t>();
    zend_long small = p.ConsumeIntegralInRange<zend_long>(-2000, 2000);  // bounds pow exponent / precision
    php::String s1 = phpx_fuzz_str(p, 200), s2 = phpx_fuzz_str(p, 200), s3 = phpx_fuzz_str(p, 200);
    uint8_t which = op % 18;
    phpx_fuzz_run([&] {
        Variant a = Decimal::newInstance(Variant(s1));
        Variant b = Decimal::newInstance(Variant(s2));
        Variant n((zend_long) small);
        Variant r;
        switch (which) {
        case 0: r = Decimal::add(a, b); break;
        case 1: r = Decimal::sub(a, b); break;
        case 2: r = Decimal::mul(a, b); break;
        case 3: r = Decimal::div(a, b); break;
        case 4: r = Decimal::mod(a, b); break;
        case 5: r = Decimal::neg(a); break;
        case 6: r = Decimal::cmp(a, b); break;
        case 7: r = Decimal::abs(a); break;
        case 8: r = Decimal::pow(a, n); break;
        case 9: r = Decimal::divmod(a, b); break;
        case 10: r = Decimal::powmod(a, b, Decimal::newInstance(Variant(s3))); break;
        case 11: r = Decimal::sqrt(a); break;
        case 12: r = Decimal::floor(a); break;
        case 13: r = Decimal::ceil(a); break;
        case 14: r = Decimal::round(a, n); break;
        case 15: r = Decimal::toBigInt(a); break;
        case 16: r = Decimal::add(a, Variant(s2)); break;
        default: r = Decimal::mul(a, n); break;
        }
        phpx_fuzz_run([&] { Decimal::toString(a); Decimal::toInt(a); Decimal::toFloat(a); Decimal::toBool(a); });
        phpx_fuzz_run([&] { r.toString(); });
    });
    return 0;
}
