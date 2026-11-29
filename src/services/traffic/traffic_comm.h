#pragma once

#ifdef __cplusplus
extern "C" {
#endif

typedef struct traffic_counts {
  unsigned long long byte_rx;
  unsigned long long packet_rx;
} traffic_counts_t;

#ifdef __cplusplus
}
#endif
