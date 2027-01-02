#include <stdio.h>
#include <stdlib.h>

__attribute__((noinline)) int fixture_target(int value) {
    return value == 3 ? 7 : 10;
}

int main(int argc, char **argv) {
    int value = argc == 2 ? atoi(argv[1]) : 3;
    printf("credit=%d\n", fixture_target(value));
    return 0;
}
