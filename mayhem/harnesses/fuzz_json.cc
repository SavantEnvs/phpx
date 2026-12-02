// php::fn::json_decode / json_encode and the php::Array / std array functions over decoded data.
#include "phpx_fuzz_common.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***) { phpx_fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzedDataProvider p(data, size);
    bool assoc = p.ConsumeBool();
    zend_long depth = p.ConsumeIntegralInRange<zend_long>(1, 600);
    int options = p.ConsumeIntegral<int>() & (PHP_JSON_OBJECT_AS_ARRAY | PHP_JSON_BIGINT_AS_STRING |
                                               PHP_JSON_INVALID_UTF8_IGNORE | PHP_JSON_INVALID_UTF8_SUBSTITUTE);
    zend_long off = p.ConsumeIntegral<zend_long>();
    zend_long len = p.ConsumeIntegral<zend_long>();
    bool preserve = p.ConsumeBool();
    std::string rest = p.ConsumeRemainingBytesAsString();
    php::String s(rest.data(), rest.size());
    phpx_fuzz_run([&] {
        php::Variant j = php::fn::json_decode(s, assoc, depth, options);
        phpx_fuzz_run([&] { php::fn::json_encode(j, PHP_JSON_PARTIAL_OUTPUT_ON_ERROR); });
        phpx_fuzz_run([&] { j.serialize(); });
        if (!j.isArray()) return;
        php::Array a(j);
        phpx_fuzz_run([&] { a.slice(off, len, preserve); });
        phpx_fuzz_run([&] { php::fn::array_keys(a); php::fn::array_values(a); });
        phpx_fuzz_run([&] { php::fn::array_merge(a, a); });
        phpx_fuzz_run([&] { php::fn::count(a, 1); });
        phpx_fuzz_run([&] {
            if (a.count() > 0) {
                php::Variant first = a.begin().value();
                php::fn::array_search(first, a, preserve);
                php::fn::in_array(first, a, !preserve);
                a.contains(first);
            }
        });
        phpx_fuzz_run([&] { php::fn::array_key_first(a); php::fn::array_key_last(a); });
        phpx_fuzz_run([&] { php::Array b(a); b.sort(preserve); });
    });
    return 0;
}
