// SPDX-License-Identifier: BSD-3-Clause

#define _GNU_SOURCE
#define PAGE_SIZE 4096
#define STACK_SIZE (1024 * 1024)
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <elf.h>
#include <string.h>

void *map_elf(const char *filename)
{
	// This part helps you store the content of the ELF file inside the buffer.
	struct stat st;
	void *file;
	int fd;

	fd = open(filename, O_RDONLY);
	if (fd < 0)
	{
		perror("open");
		exit(1);
	}

	fstat(fd, &st);

	file = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	if (file == MAP_FAILED)
	{
		perror("mmap");
		close(fd);
		exit(1);
	}

	return file;
}

void load_and_run(const char *filename, int argc, char **argv, char **envp)
{
	// Contents of the ELF file are in the buffer: elf_contents[x] is the x-th byte of the ELF file.
	void *elf_contents = map_elf(filename);

	/**
	 * TODO: ELF Header Validation
	 * Validate ELF magic bytes - "Not a valid ELF file" + exit code 3 if invalid.
	 * Validate ELF class is 64-bit (ELFCLASS64) - "Not a 64-bit ELF" + exit code 4 if invalid.
	 */
	Elf64_Ehdr *elf_header = (Elf64_Ehdr *)elf_contents;
	if (memcmp(elf_header->e_ident, ELFMAG, SELFMAG) != 0)
	{
		fprintf(stderr, "Not a valid ELF file\n");
		exit(3);
	}
	if (elf_header->e_ident[EI_CLASS] != ELFCLASS64)
	{
		fprintf(stderr, "Not a 64-bit ELF\n");
		exit(4);
	}
	/**
	 * TODO: Load PT_LOAD segments
	 * For minimal syscall-only binaries.
	 * For each PT_LOAD segment:
	 * - Map the segments in memory. Permissions can be RWX for now.
	 */
	Elf64_Phdr *elf_seg = (Elf64_Phdr *)((char *)elf_contents + elf_header->e_phoff);
	int aux;
	for (int i = 0; i < elf_header->e_phnum; i++)
	{
		if (elf_seg[i].p_type == PT_LOAD)
		{
			aux = i;
			size_t page_s = sysconf(_SC_PAGESIZE);
			Elf64_Addr start_m = elf_seg[aux].p_vaddr & ~(page_s - 1);
			size_t map_s = (elf_seg[aux].p_vaddr - start_m) + elf_seg[aux].p_memsz;

			void *map = mmap(
				(void *)start_m, map_s,
				PROT_READ | PROT_WRITE | PROT_EXEC,
				MAP_ANONYMOUS | MAP_PRIVATE | MAP_FIXED, -1, 0);
			memcpy((void *)elf_seg[aux].p_vaddr,
				   (char *)elf_contents + elf_seg[aux].p_offset, elf_seg[aux].p_filesz);
			if (elf_seg[aux].p_filesz < elf_seg[aux].p_memsz)
			{
				memset((void *)(elf_seg[aux].p_vaddr + elf_seg[aux].p_filesz),
					   0, elf_seg[aux].p_memsz - elf_seg[aux].p_filesz);
			}

			int prot = 0;
			if (elf_seg[aux].p_flags & PF_R)
			{
				prot |= PROT_READ;
			}
			if (elf_seg[aux].p_flags & PF_W)
			{
				prot |= PROT_WRITE;
			}
			if (elf_seg[aux].p_flags & PF_X)
			{
				prot |= PROT_EXEC;
			}
			if (mprotect((void *)start_m, map_s, prot) < 0)
			{
				fprintf(stderr, "Eroare la mprotect\n");
				exit(EXIT_FAILURE);
			}
		}
	}
	void *stack = mmap(NULL, STACK_SIZE, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
	/**
	 * TODO: Load Memory Regions with Correct Permissions
	 * For each PT_LOAD segment:
	 *	- Set memory permissions according to program header p_flags (PF_R, PF_W, PF_X).
	 *	- Use mprotect() or map with the correct permissions directly using mmap().
	 */

	/**
	 * TODO: Support Static Non-PIE Binaries with libc
	 * Must set up a valid process stack, including:
	 *	- argc, argv, envp
	 *	- auxv vector (with entries like AT_PHDR, AT_PHENT, AT_PHNUM, etc.)
	 * Note: Beware of the AT_RANDOM, AT_PHDR entries, the application will crash if you do not set them up properly.
	 */
	void *sp = (char *)stack + STACK_SIZE;

	/**
	 * TODO: Support Static PIE Executables
	 * Map PT_LOAD segments at a random load base.
	 * Adjust virtual addresses of segments and entry point by load_base.
	 * Stack setup (argc, argv, envp, auxv) same as above.
	 */

	// TODO: Set the entry point and the stack pointer
	void (*entry)() = (void (*)())(Elf64_Addr)elf_header->e_entry;

	// Transfer control
	__asm__ __volatile__(
		"mov %0, %%rsp\n"
		"xor %%rbp, %%rbp\n"
		"jmp *%1\n"
		:
		: "r"(sp), "r"(entry)
		: "memory");
}

int main(int argc, char **argv, char **envp)
{
	if (argc < 2)
	{
		fprintf(stderr, "Usage: %s <static-elf-binary>\n", argv[0]);
		exit(1);
	}

	load_and_run(argv[1], argc - 1, &argv[1], envp);
	return 0;
}
