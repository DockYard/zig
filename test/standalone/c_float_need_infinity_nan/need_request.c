/* A `__need_infinity_nan` request provides exactly INFINITY and NAN, in every
 * language mode, and a later plain include still provides the full header.
 * Mirrors floatneeds0.c in clang/test/Headers/floatneeds.c. */

#if defined(INFINITY) || defined(NAN) || defined(FLT_MAX)
#error "nothing is defined before <float.h> is included"
#endif

#define __need_infinity_nan
#include <float.h>

#if !defined(INFINITY) || !defined(NAN)
#error "a __need_infinity_nan request must provide INFINITY and NAN"
#endif
#if defined(FLT_MAX)
#error "a __need_infinity_nan request must provide only INFINITY and NAN"
#endif
#if defined(__need_infinity_nan)
#error "<float.h> must consume the __need_infinity_nan request"
#endif

#include <float.h>

#if !defined(FLT_MAX) || !defined(INFINITY) || !defined(NAN)
#error "a plain <float.h> after the request must provide the full header"
#endif

int plain_include_flt_max_is_finite(void);

int main(void) {
    if (!(INFINITY > FLT_MAX)) return 1;
    if (!(NAN != NAN)) return 2;
    if (!plain_include_flt_max_is_finite()) return 3;
    return 0;
}
