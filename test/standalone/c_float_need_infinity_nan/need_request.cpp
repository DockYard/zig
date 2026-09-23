// libc++ precedes Clang's builtin headers on the C++ include path. Including
// <cfloat> first puts any libc++-owned <float.h> behind its include guard,
// which is the state in which the macOS 27 SDK's <math.h> makes its
// __need_infinity_nan request while libc++'s own sources compile.
#include <cfloat>

// libc++'s removed <float.h> only added these two, which Clang's builtin
// header provides from C++11 on (libc++ tests float_h.compile.pass.cpp and
// cfloat.pass.cpp).
#if !defined(FLT_EVAL_METHOD) || !defined(DECIMAL_DIG)
#error "<cfloat> must provide FLT_EVAL_METHOD and DECIMAL_DIG from C++11 on"
#endif

#define __need_infinity_nan
#include <float.h>
#undef __need_infinity_nan

#if !defined(INFINITY) || !defined(NAN)
#error "a __need_infinity_nan request must reach Clang's <float.h> under libc++"
#endif

int main() {
    if (!(INFINITY > FLT_MAX)) return 1;
    if (!(NAN != NAN)) return 2;
    return 0;
}
