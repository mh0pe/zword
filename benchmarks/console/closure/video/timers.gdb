set pagination off
set displaced-stepping off
set confirm off
set print thread-events off
set stop-on-solib-events 0
set auto-solib-add off
handle SIGSEGV nostop noprint pass
handle SIGILL nostop noprint pass
handle SIGBUS nostop noprint pass
handle SIGUSR1 nostop noprint pass
handle SIGUSR2 nostop noprint pass
handle SIGFPE nostop noprint pass
handle SIGPIPE nostop noprint pass
if *(unsigned int *)0x320d0 != 0xa1e58955
  quit 2
end
hbreak *0x68bce
set $count=0
while ($count < 550)
 continue
 if $pc != 0x68bce
   quit 2
 end
 printf "TICK %u %u %u %u\n", *(unsigned int *)0x26889c, *(unsigned int *)($rsp+0x24), *(unsigned int *)($rsp+0x20), *(unsigned int *)0x2671ec
 set $count=$count+1
end
detach
quit
