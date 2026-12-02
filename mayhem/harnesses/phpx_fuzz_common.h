// Shared setup for the phpx API harnesses.
//
// One embedded PHP request is started once (php_embed_init + php::request_init, the order upstream's
// tests/src/main.cpp uses) and kept alive. Kept across inputs on purpose: the engine/module state and
// (for some harnesses) classes declared once by a fixed prelude; a harness that lets inputs write
// prelude state (fuzz_object's static properties) resets it after every input. Each input
// runs inside zend_try (fatal errors longjmp out of the engine; this is the engine's own error path,
// the same one upstream's main() uses) and catches the zend_object* exceptions phpx throws; any
// pending exception is cleared so the next input starts clean. Nothing an input creates outlives it
// (every phpx value is a local of the input's call).
//
// USE_ZEND_ALLOC=0 routes emalloc to the system allocator so ASan sees phpx's own buffers (it is
// set before the engine starts; it is process setup, not a sanitizer option). Output is discarded.
#pragma once
#include "phpx.h"
#include "phpx_std.h"
#include <sapi/embed/php_embed.h>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <functional>
#include <utility>
#include <fuzzer/FuzzedDataProvider.h>

static size_t phpx_fuzz_discard(const char *, size_t len) { return len; }

// phpx is an extension API: its methods run inside a PHP function call (upstream's tests run inside
// the internal function main()), and Zend's argument-error paths read the active frame. So every
// input runs inside the internal function phpx_fuzz_entry(), registered the same way upstream's
// tests/src/main.cpp registers main() (an extra module passed to php_module_startup).
static std::function<void()> *phpx_fuzz_body = nullptr;
static int phpx_fuzz_depth = 0;

static void phpx_fuzz_guarded(const std::function<void()> &fn) {
    zend_execute_data *saved = EG(current_execute_data);
    zend_try {
        try {
            fn();
        } catch (zend_object *) {
        }
    } zend_end_try();
    EG(current_execute_data) = saved;
    if (EG(exception)) zend_clear_exception();
}

static ZEND_FUNCTION(phpx_fuzz_entry) {
    (void) execute_data;
    phpx_fuzz_depth++;
    phpx_fuzz_guarded(*phpx_fuzz_body);
    phpx_fuzz_depth--;
    RETURN_NULL();
}

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(phpx_fuzz_arginfo, 0, 0, IS_NULL, 0)
ZEND_END_ARG_INFO()

static const zend_function_entry phpx_fuzz_functions[] = {
    ZEND_FE(phpx_fuzz_entry, phpx_fuzz_arginfo) ZEND_FE_END};

static zend_module_entry phpx_fuzz_module = {
    STANDARD_MODULE_HEADER, "phpx_fuzz", phpx_fuzz_functions, nullptr, nullptr, nullptr, nullptr,
    nullptr, "1", STANDARD_MODULE_PROPERTIES,
};

static int phpx_fuzz_startup(sapi_module_struct *sapi_module) {
    return php_module_startup(sapi_module, &phpx_fuzz_module);
}

static zend_function *phpx_fuzz_entry_fn = nullptr;

static void phpx_fuzz_init(const char *prelude = nullptr) {
    static bool done = false;
    if (done) return;
    done = true;
    setenv("USE_ZEND_ALLOC", "0", 1);
    php_embed_module.ub_write = phpx_fuzz_discard;
    php_embed_module.startup = phpx_fuzz_startup;
    static char arg0[] = "phpx-fuzz";
    static char *argv[] = {arg0, nullptr};
    if (php_embed_init(1, argv) == FAILURE) abort();
    php::request_init();
    zend_alter_ini_entry_chars(zend_string_init_interned("display_errors", 14, 1), "0", 1,
                               PHP_INI_SYSTEM, PHP_INI_STAGE_RUNTIME);
    zend_alter_ini_entry_chars(zend_string_init_interned("error_reporting", 15, 1), "0", 1,
                               PHP_INI_SYSTEM, PHP_INI_STAGE_RUNTIME);
    phpx_fuzz_entry_fn = (zend_function *) zend_hash_str_find_ptr(EG(function_table), "phpx_fuzz_entry", 15);
    if (!phpx_fuzz_entry_fn) abort();
    if (prelude) {
        zend_first_try {
            try { php::eval(prelude); } catch (zend_object *) { abort(); }
        } zend_end_try();
        if (EG(exception)) abort();
    }
}

// Runs fn inside phpx_fuzz_entry() (or, when already inside it, under its own zend_try/catch so one
// throwing call does not skip the rest of the input).
template <typename F>
static void phpx_fuzz_run(F &&fn) {
    std::function<void()> body(std::forward<F>(fn));
    if (phpx_fuzz_depth > 0) {
        phpx_fuzz_guarded(body);
        return;
    }
    phpx_fuzz_body = &body;
    zend_try {
        zval retval;
        ZVAL_UNDEF(&retval);
        zend_call_known_function(phpx_fuzz_entry_fn, nullptr, nullptr, &retval, 0, nullptr, nullptr);
        zval_ptr_dtor(&retval);
    } zend_end_try();
    phpx_fuzz_body = nullptr;
    phpx_fuzz_depth = 0;
    EG(current_execute_data) = nullptr;
    if (EG(exception)) zend_clear_exception();
}

static php::String phpx_fuzz_str(FuzzedDataProvider &p, size_t max = 256) {
    std::string s = p.ConsumeRandomLengthString(max);
    return php::String(s.data(), s.size());
}
