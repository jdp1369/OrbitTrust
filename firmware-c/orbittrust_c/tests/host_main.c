#include <stdlib.h>
#include <string.h>
#include "ot_selftest.h"
int main(int argc, char **argv) {
    int fails = ot_selftest();
    if (argc > 1 && strcmp(argv[1], "bench") == 0) ot_bench(argc > 2 ? atoi(argv[2]) : 5);
    return fails ? 1 : 0;
}
