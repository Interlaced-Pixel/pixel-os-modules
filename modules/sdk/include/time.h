#ifndef PIXEL_SDK_TIME_H
#define PIXEL_SDK_TIME_H
#include <stdint.h>
typedef int64_t time_t;
#ifdef __cplusplus
extern "C" {
#endif
time_t time(time_t *result);
#ifdef __cplusplus
}
#endif
#endif
