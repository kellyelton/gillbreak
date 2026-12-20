#define _GNU_SOURCE
#include <stdio.h>
#include <unistd.h>
int main(int argc,char **argv){
    if(argc<2) return 1;
    setresgid(0,0,0); setresuid(0,0,0);
    char *av[]={"/system/bin/sh","-c",argv[1],NULL};
    execv("/system/bin/sh",av);
    perror("execv"); return 127;
}
