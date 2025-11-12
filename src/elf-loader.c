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
#include <sys/random.h>

void *map_elf(const char *filename)
{
	// This part helps you store the content of the ELF file inside the buffer.
	struct stat st;
	void *file;
	int fd;

	fd = open(filename, O_RDONLY);
	if (fd < 0) {
		perror("open");
		exit(1);
	}

	fstat(fd, &st);

	file = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	if (file == MAP_FAILED) {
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

	if (memcmp(elf_header->e_ident, ELFMAG, SELFMAG) != 0) {
		fprintf(stderr, "Not a valid ELF file\n");
		exit(3);
	}
	if (elf_header->e_ident[EI_CLASS] != ELFCLASS64) {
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

    void *load_base = NULL;
    if (elf_header->e_type == ET_DYN) {
        size_t page_s = sysconf(_SC_PAGESIZE);
        Elf64_Addr min_vaddr = ~(Elf64_Addr)0, max_end = 0;

        for (int i = 0; i < elf_header->e_phnum; i++) {
            if(elf_seg[i].p_type != PT_LOAD) 
                continue;
            Elf64_Addr start = elf_seg[i].p_vaddr & ~(page_s - 1);
            Elf64_Addr final = (elf_seg[i].p_vaddr + elf_seg[i].p_memsz + page_s - 1) &
            ~(page_s - 1);
            if (start < min_vaddr)
                min_vaddr = start;
            if (final > max_end)
                max_end = final;
        }

        size_t span = (size_t)(max_end - min_vaddr);

        void *reserve = mmap(NULL, span, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        load_base = reserve;
    }

	for (int i = 0; i < elf_header->e_phnum; i++) {
		if (elf_seg[i].p_type == PT_LOAD) {
			size_t page_s = sysconf(_SC_PAGESIZE);
            Elf64_Addr seg_va = (Elf64_Addr)load_base + elf_seg[i].p_vaddr;
            Elf64_Addr start_m = seg_va & ~(page_s - 1);
			size_t map_s = (seg_va - start_m) + elf_seg[i].p_memsz;

			void *map = mmap(
				(void *)start_m, map_s,
				PROT_READ | PROT_WRITE | PROT_EXEC,
				MAP_ANONYMOUS | MAP_PRIVATE | MAP_FIXED, -1, 0);
			if (map == MAP_FAILED)
				fprintf(stderr, "Eroare la mmap");
			memcpy((void *)seg_va,
				   (char *)elf_contents + elf_seg[i].p_offset, elf_seg[i].p_filesz);
			if (elf_seg[i].p_filesz < elf_seg[i].p_memsz) {
				memset((void *)(seg_va + elf_seg[i].p_filesz),
					   0, elf_seg[i].p_memsz - elf_seg[i].p_filesz);
			}

			int prot = 0;

			if (elf_seg[i].p_flags & PF_R)
				prot |= PROT_READ;
			if (elf_seg[i].p_flags & PF_W)
				prot |= PROT_WRITE;
			if (elf_seg[i].p_flags & PF_X)
				prot |= PROT_EXEC;
			if (mprotect((void *)start_m, map_s, prot) < 0) {
				fprintf(stderr, "Eroare la mprotect\n");
				exit(EXIT_FAILURE);
			}
		}
	}
	void *stack = mmap(NULL, STACK_SIZE, PROT_READ |
        PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
	if (stack == MAP_FAILED)
		fprintf(stderr, "Eroare la mmap stack");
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
    int envc = 0;

    for (char **e = envp; e && *e; ++e)
        envc++;
    size_t cnt_bytes = 0;

    for (int i = 0; i < argc; i++)
        cnt_bytes += strlen(argv[i]) + 1; 
    for (int i = 0; i < envc; i++)
        cnt_bytes += strlen(envp[i]) + 1;
    sp -= cnt_bytes;

    char *start_p = (char *)sp;
    char *tmp = start_p;

    char **argv_adr = malloc(argc * sizeof(char *));
    char **envp_adr = malloc(envc *sizeof(char *));

    for (int i = 0; i < argc; i++) {
        size_t len = strlen(argv[i]) + 1;
        memcpy(tmp, argv[i], len);
        argv_adr[i] = tmp;
        tmp +=len;
    }
    for (int i = 0; i < envc; i++) {
        size_t len = strlen(envp[i]) + 1;
        memcpy(tmp, envp[i], len);
        envp_adr[i] = tmp;
        tmp += len;
    }
    unsigned char rand[16];

    getrandom(rand, sizeof(rand), 0);
    sp -= sizeof(rand);
    void *rand_ptr = (void *)sp;
    memcpy(rand_ptr, rand, sizeof(rand));
    
    Elf64_Addr at_phdr = 0;
    for (int j = 0; j < elf_header->e_phnum; j++) {
        if(elf_seg[j].p_type != PT_LOAD) 
            continue;
        Elf64_Off off = elf_header->e_phoff;
        Elf64_Off seg_off = elf_seg[j].p_offset;
        Elf64_Off seg_end = elf_seg[j].p_offset + elf_seg[j].p_filesz;
        size_t ph_tab_s = (size_t)elf_header->e_phnum * elf_header->e_phentsize;

        if (off >= seg_off && off + ph_tab_s <= seg_end) {
            at_phdr = (Elf64_Addr)load_base + elf_seg[j].p_vaddr + (off - seg_off);
            break;
        }
    }
    if (!at_phdr) {
        for (int j = 0; j < elf_header->e_phnum; j++) {
            if (elf_seg[j].p_type == PT_PHDR) {
                at_phdr = elf_seg[j].p_vaddr + (Elf64_Addr)load_base;
                break;
            }
        }
    }
    int i = 0;
    Elf64_auxv_t auxv[16];
    auxv[i].a_type = AT_PHDR;
    auxv[i++].a_un.a_val = at_phdr;
    auxv[i].a_type = AT_PHENT;
    auxv[i++].a_un.a_val = sizeof(Elf64_Phdr);
    auxv[i].a_type = AT_PHNUM;
    auxv[i++].a_un.a_val = elf_header->e_phnum;
    auxv[i].a_type = AT_ENTRY;
    auxv[i++].a_un.a_val =(Elf64_Addr)((Elf64_Addr)load_base + elf_header->e_entry);
    auxv[i].a_type = AT_PAGESZ;
    auxv[i++].a_un.a_val = PAGE_SIZE;
    auxv[i].a_type = AT_RANDOM;
    auxv[i++].a_un.a_val = (Elf64_Addr)rand_ptr;
    auxv[i].a_type = AT_NULL;
    auxv[i++].a_un.a_val = 0;

    sp-= i * sizeof(Elf64_auxv_t);
    memcpy(sp, auxv, i * sizeof(Elf64_auxv_t));

    sp -= (envc + 1) *sizeof(char *);
    char **envp_vec = (char **)sp;
    for (int j = 0; j < envc; j++) 
        envp_vec[j] = envp_adr[j];
    envp_vec[envc] = NULL;

    sp -= (argc + 1) * sizeof(char *);
    char **argv_vec = (char **)sp;
    for (int j = 0; j < argc; j++) 
        argv_vec[j] = argv_adr[j];
    argv_vec[argc] = NULL;

    sp -= sizeof(long);
    *(long *)sp = argc;
	/**
	 * TODO: Support Static PIE Executables
	 * Map PT_LOAD segments at a random load base.
	 * Adjust virtual addresses of segments and entry point by load_base.
	 * Stack setup (argc, argv, envp, auxv) same as above.
	 */
    

	// TODO: Set the entry point and the stack pointer
	void (*entry)() = (void (*)())((Elf64_Addr)load_base + elf_header->e_entry);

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
	if (argc < 2) {
		fprintf(stderr, "Usage: %s <static-elf-binary>\n", argv[0]);
		exit(1);
	}

	load_and_run(argv[1], argc - 1, &argv[1], envp);
	return 0;
}
