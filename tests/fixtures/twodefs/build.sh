gcc -DPROBE_A -c twice.c -o a.o
gcc -c twice.c -o b.o
rm -f a.o b.o
