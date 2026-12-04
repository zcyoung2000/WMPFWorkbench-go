#ifndef WMPF_PROBE_FIXTURE_H
#define WMPF_PROBE_FIXTURE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int wmpf_probe_add(int a, int b);
void *wmpf_fixture_object(void);
uint32_t wmpf_fixture_applet_version(void);
uint32_t wmpf_fixture_xweb_version(void);
int32_t wmpf_fixture_query_interface(void *self, const char *name, void *out);
void wmpf_fixture_secondary_entry(void);
void *wmpf_fixture_contract_object(void);
void *wmpf_fixture_activity_root(void);
void *wmpf_fixture_activity_not_ready_root(void);

#ifdef __cplusplus
}
#endif
#endif
