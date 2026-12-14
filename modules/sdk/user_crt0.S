/* SPDX-License-Identifier: GPL-3.0-or-later */
	.section .text.start, "ax"
	.global _start
	.type _start, %function
_start:
	bl pixel_user_main
	svc #1
1:
	wfe
	b 1b
	.size _start, .-_start
