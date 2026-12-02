// php::BigInt (GMP-backed): string constructor, arithmetic, bit ops, shifts and conversions.
#include "phpx_fuzz_common.h"
#include "phpx_big_int.h"
using php::BigInt; using php::Variant;

extern "C" int LLVMFuzzerInitialize(int *, char ***) { phpx_fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzedDataProvider p(data, size);
    uint8_t op = p.ConsumeIntegral<uint8_t>();
    zend_long small = p.ConsumeIntegralInRange<zend_long>(-70000, 70000);  // bounds pow/shift result size
    php::String s1 = phpx_fuzz_str(p, 200), s2 = phpx_fuzz_str(p, 200), s3 = phpx_fuzz_str(p, 200);
    phpx_fuzz_run([&] {
        Variant a = BigInt::newInstance(Variant(s1));
        Variant b = BigInt::newInstance(Variant(s2));
        Variant n((zend_long) small);
        Variant r;
        switch (op % 22) {
        case 0: r = BigInt::add(a, b); break;
        case 1: r = BigInt::sub(a, b); break;
        case 2: r = BigInt::mul(a, b); break;
        case 3: r = BigInt::div(a, b); break;
        case 4: r = BigInt::mod(a, b); break;
        case 5: r = BigInt::pow(a, n); break;
        case 6: r = BigInt::neg(a); break;
        case 7: r = BigInt::cmp(a, b); break;
        case 8: r = BigInt::abs(a); break;
        case 9: r = BigInt::gcd(a, b); break;
        case 10: r = BigInt::divmod(a, b); break;
        case 11: r = BigInt::powmod(a, b, BigInt::newInstance(Variant(s3))); break;
        case 12: r = BigInt::sqrt(a); break;
        case 13: r = BigInt::bitAnd(a, b); break;
        case 14: r = BigInt::bitOr(a, b); break;
        case 15: r = BigInt::bitXor(a, b); break;
        case 16: r = BigInt::bitNot(a); break;
        case 17: r = BigInt::testBit(a, n); break;
        case 18: r = BigInt::popCount(a); break;
        case 19: r = BigInt::bitShiftLeft(a, n); break;
        case 20: r = BigInt::bitShiftRight(a, n); break;
        default: r = BigInt::add(a, Variant(s2)); break;  // mixed BigInt/string operand
        }
        phpx_fuzz_run([&] { BigInt::toString(a); BigInt::toInt(a); BigInt::toFloat(a); BigInt::toBool(a); });
        phpx_fuzz_run([&] { BigInt::toBigDecimal(a); });
        if (r.isObject()) phpx_fuzz_run([&] { BigInt::toString(r); });
        else phpx_fuzz_run([&] { r.toString(); });
    });
    return 0;
}
