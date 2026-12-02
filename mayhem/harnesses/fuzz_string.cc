// php::String methods with fuzzed subject, pattern/delimiter and offsets.
#include "phpx_fuzz_common.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***) { phpx_fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzedDataProvider p(data, size);
    uint8_t op = p.ConsumeIntegral<uint8_t>();
    zend_long a = p.ConsumeIntegral<zend_long>();
    zend_long b = p.ConsumeIntegral<zend_long>();
    php::String arg = phpx_fuzz_str(p, 128);
    std::string rest = p.ConsumeRemainingBytesAsString();
    php::String s(rest.data(), rest.size());
    phpx_fuzz_run([&] {
        switch (op % 16) {
        case 0: s.match(arg, a & 0x3ff, b); break;
        case 1: s.matchAll(arg, a & 0x3ff, b); break;
        case 2: s.substr(a, b); break;
        case 3: s.offsetGet(a); break;
        case 4: { php::String t(s); t.offsetSet(a, php::Variant(arg)); t.toString(); break; }
        case 5: s.split(arg, b); break;
        case 6: s.stripTags(arg, a & 1); break;
        case 7: s.base64Decode().base64Encode(); break;
        case 8: s.escape((int) a).unescape((int) b); break;
        case 9: s.trim(arg.data(), (php::TrimMode) (1 + (a & 1) + (b & 1))); break;
        case 10: s.addSlashes().stripSlashes(); break;
        case 11: s.basename(arg); s.dirname(); break;
        case 12: s.lower(); s.upper(); s.hashCode(); break;
        case 13: s.equals(arg, a & 1); s.isNumeric(); break;
        case 14: s.offset(a); break;
        default: php::concat(s, arg); break;
        }
    });
    return 0;
}
