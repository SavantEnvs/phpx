// php::fn std string / misc / hash functions and php::concat.
#include "phpx_fuzz_common.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***) { phpx_fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzedDataProvider p(data, size);
    uint8_t op = p.ConsumeIntegral<uint8_t>();
    zend_long a = p.ConsumeIntegral<zend_long>();
    php::String s1 = phpx_fuzz_str(p, 128);
    std::string rest = p.ConsumeRemainingBytesAsString();
    php::String s2(rest.data(), rest.size());
    phpx_fuzz_run([&] {
        switch (op % 14) {
        case 0: { php::Array parts = php::fn::explode(s1, s2, a); php::fn::implode(s1, parts); break; }
        case 1: php::fn::strpos(s2, s1, a); php::fn::stripos(s2, s1, a); php::fn::strrpos(s2, s1, a); break;
        case 2: php::fn::strstr(s2, s1, a & 1); php::fn::stristr(s2, s1, a & 2); break;
        case 3: php::fn::substr(s2, a, php::Variant((zend_long) (a >> 3))); break;
        // str_repeat's output size is times*len; bound times so the input cannot just request gigabytes
        case 4: php::fn::str_repeat(s1, a % 4096); break;
        case 5: php::fn::dirname(s2, (int) a); php::fn::basename(s2, s1); break;
        case 6: php::fn::parse_str(s2); break;
        case 7: php::fn::version_compare(s1, s2, php::Variant(s1)); php::fn::version_compare(s1, s2); break;
        case 8: php::fn::md5(s2, a & 1); php::fn::sha1(s2, a & 2); break;
        case 9: php::fn::hash(s1, s2, a & 1); break;
        case 10: php::fn::trim(s2, s1.data(), s1.length()); php::fn::ltrim(s2); php::fn::rtrim(s2, s1.data(), s1.length()); break;
        case 11: php::fn::strtolower(s2); php::fn::strtoupper(s2); break;
        case 12: php::concat(s1, s2); break;
        default: { php::Array parts = php::fn::explode(s1, s2); php::concat(parts.get((zend_ulong) 0), s1); break; }
        }
    });
    return 0;
}
