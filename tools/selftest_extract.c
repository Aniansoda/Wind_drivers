 

#include <stdio.h>
#include "loader.h"

int main(int argc, char **argv)
{
	const char *dest = (argc > 1) ? argv[1] : "/tmp/wind-selftest.ko";
	int rc = wind_payload_extract(dest);

	printf("extract rc=%d -> %s\n", rc, dest);
	return rc != 0;
}
