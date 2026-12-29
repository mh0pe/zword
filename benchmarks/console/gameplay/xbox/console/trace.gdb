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
hbreak *0x32196 if *(unsigned int *)0x23b614 == 0x210104
continue
if $pc != 0x32196
  quit 2
end
set $caller=(unsigned int)$pc
set $target=(unsigned int)$eax
set $stack=(unsigned int)$rsp
set $state=*(unsigned int *)0x23b614
if ($target<0x11000) || ($target>=0x1de000)
  quit 3
end
delete breakpoints
hbreak *$target
continue
if ($pc != $target) || ((unsigned int)$rsp != $stack-4)
  quit 4
end
if *(unsigned int *)$rsp != $caller+2
  quit 5
end
printf "XBE call 0x%x 0x%x state=0x%x\n", $caller, $target, $state
delete breakpoints
hbreak *0x32210
continue
if $pc != 0x32210
  quit 2
end
set $caller=(unsigned int)$pc
set $target=(unsigned int)$eax
set $stack=(unsigned int)$rsp
set $state=*(unsigned int *)0x23b614
if ($target<0x11000) || ($target>=0x1de000)
  quit 3
end
delete breakpoints
hbreak *$target
continue
if ($pc != $target) || ((unsigned int)$rsp != $stack-4)
  quit 4
end
if *(unsigned int *)$rsp != $caller+2
  quit 5
end
printf "XBE call 0x%x 0x%x state=0x%x\n", $caller, $target, $state
delete breakpoints
hbreak *0x32321
continue
if $pc != 0x32321
  quit 2
end
set $caller=(unsigned int)$pc
set $target=(unsigned int)$eax
set $stack=(unsigned int)$rsp
set $state=*(unsigned int *)0x23b614
if ($target<0x11000) || ($target>=0x1de000)
  quit 3
end
delete breakpoints
hbreak *$target
continue
if ($pc != $target) || ((unsigned int)$rsp != $stack-4)
  quit 4
end
if *(unsigned int *)$rsp != $caller+2
  quit 5
end
printf "XBE call 0x%x 0x%x state=0x%x\n", $caller, $target, $state
delete breakpoints
hbreak *0x323a0
continue
if $pc != 0x323a0
  quit 2
end
set $caller=(unsigned int)$pc
set $target=(unsigned int)$eax
set $stack=(unsigned int)$rsp
set $state=*(unsigned int *)0x23b614
if ($target<0x11000) || ($target>=0x1de000)
  quit 3
end
delete breakpoints
hbreak *$target
continue
if ($pc != $target) || ((unsigned int)$rsp != $stack-4)
  quit 4
end
if *(unsigned int *)$rsp != $caller+2
  quit 5
end
printf "XBE call 0x%x 0x%x state=0x%x\n", $caller, $target, $state
delete breakpoints
hbreak *0x63e43
continue
if $pc != 0x63e43
  quit 2
end
set $caller=(unsigned int)$pc
set $target=(unsigned int)$eax
set $stack=(unsigned int)$rsp
set $state=*(unsigned int *)0x23b614
if ($target<0x11000) || ($target>=0x1de000)
  quit 3
end
delete breakpoints
hbreak *$target
continue
if ($pc != $target) || ((unsigned int)$rsp != $stack)
  quit 4
end
printf "XBE jump 0x%x 0x%x state=0x%x\n", $caller, $target, $state
delete breakpoints
detach
quit
