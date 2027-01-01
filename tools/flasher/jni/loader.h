#ifndef _LOADER_H_
#define _LOADER_H_

int wind_payload_extract(const char *dest);
int wind_payload_load_mem(const char *params);

 

#define WPE_OK          0
#define WPE_NO_PAYLOAD  (-1)
#define WPE_NO_MATCH    (-2)
#define WPE_BAD_B64     (-3)
#define WPE_IO          (-4)
#define WPE_BAD_SIZE    (-5)
#define WPE_NO_SUPPORT  (-6)
#define WPE_LOAD_FAIL   (-7)

#endif
