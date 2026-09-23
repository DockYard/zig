/* A plain include keeps the standard's visibility rules: INFINITY and NAN
 * belong to <float.h> from C23 on, and strict earlier modes do not see them
 * unless requested. Mirrors floatneeds1.c in clang/test/Headers/floatneeds.c. */

#include <float.h>

#if !defined(FLT_MAX)
#error "<float.h> must define FLT_MAX"
#endif

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 202311L
#if !defined(INFINITY) || !defined(NAN)
#error "C23 <float.h> must define INFINITY and NAN"
#endif
#elif defined(INFINITY) || defined(NAN)
#error "strict pre-C23 <float.h> must not define INFINITY or NAN unless requested"
#endif

int plain_include_flt_max_is_finite(void) {
    return FLT_MAX < __builtin_inff();
}
