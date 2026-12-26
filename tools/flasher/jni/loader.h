#ifndef _LOADER_H_
#define _LOADER_H_

int wind_payload_extract(const char *dest);
int wind_payload_load_mem(const char *params);

/* 刷入前准备内核符号地址（会先把 kptr_restrict 置 0） */
void wind_kptr_unrestrict(void);
int  wind_kptr_read(void);
unsigned long wind_ksym_addr(const char *name);

#define WPE_OK          0
#define WPE_NO_PAYLOAD  (-1)
#define WPE_NO_MATCH    (-2)
#define WPE_BAD_B64     (-3)
#define WPE_IO          (-4)
#define WPE_BAD_SIZE    (-5)
#define WPE_NO_SUPPORT  (-6)
#define WPE_LOAD_FAIL   (-7)

#endif
