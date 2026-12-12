// SPDX-License-Identifier: MIT
#define R_LOG_ORIGIN "decomp"
#include <r_core.h>
#include <r_codemeta.h>
#include "core_vd.h"

extern void *decomp_r2_cache_new(void);
extern void decomp_r2_cache_free(void *cache);
extern VdCode *decomp_r2_render(void *cache, VdTarget *target);

// The V runtime collects with a threaded Boehm GC that aborts when it runs on
// a thread it does not know ("Collecting from unknown thread"), and radare2
// hosts like anycode call plugins from their own worker threads
struct GC_stack_base {
	void *mem_base;
};
extern void GC_allow_register_threads(void);
extern int GC_thread_is_registered(void);
extern int GC_get_stack_base(struct GC_stack_base *sb);
extern int GC_register_my_thread(const struct GC_stack_base *sb);
extern int GC_unregister_my_thread(void);

static VdCode *vd_render(void *cache, VdTarget *target) {
	static R_TH_LOCAL bool allowed = false;
	bool registered = false;
	if (!GC_thread_is_registered ()) {
		struct GC_stack_base sb;
		registered = GC_get_stack_base (&sb) == 0 && GC_register_my_thread (&sb) == 0;
	} else if (!allowed) {
		GC_allow_register_threads ();
		allowed = true;
	}
	VdCode *code = decomp_r2_render (cache, target);
	if (registered) {
		GC_unregister_my_thread ();
	}
	return code;
}

static RCoreHelpMessage vd_help = {
	"Usage:", "pd:vd[ajo*]", "decompile the function at the current seek",
	"pd:vd", "", "show C-like pseudocode",
	"pd:vda", "", "show disassembly alongside pseudocode",
	"pd:vdj", "", "show JSON with code and source offsets",
	"pd:vdo", "", "show source offsets alongside pseudocode",
	"pd:vd*", "", "emit radare2 commands to add pseudocode as comments",
	NULL
};

static bool vd_target(RCore *core, VdTarget *target) {
	ut64 address = core->addr;
	RAnalFunction *fcn = r_anal_get_function_at (core->anal, address);
	if (!fcn) {
		RList *functions = r_anal_get_functions_in (core->anal, address);
		fcn = r_list_first (functions);
		r_list_free (functions);
	}
	if (fcn) {
		address = fcn->addr;
	}
	RIOMap *map = core->io->va? r_io_map_get_at (core->io, address): NULL;
	RIODesc *desc = map? r_io_desc_get (core->io, map->fd): core->io->desc;
	if (!desc) {
		vd_error ("Open a binary first");
		return false;
	}
	RBinFile *bin = r_bin_file_find_by_fd (core->bin, desc->fd);
	RBinObject *obj = bin? bin->bo: NULL;
	const bool raw = !obj || !obj->info || !obj->info->has_va;
	const ut64 file_size = r_io_desc_size (desc);
	// An extracted binary (such as a universal Mach-O) has its own buffer.
	const ut64 file_offset = raw? 0: obj->boffset;
	const ut64 size = file_offset? r_buf_size (bin->buf): file_size;
	if (file_size == UT64_MAX || !size || size > INT_MAX || file_offset > file_size || size > file_size - file_offset) {
		vd_error ("Input must have a known nonzero size below 2 GiB");
		return false;
	}
	if (raw) {
		const char *arch = r_config_get (core->config, "asm.arch");
		if (r_config_get_i (core->config, "asm.bits") == 64 && !r_config_get_b (core->config, "cfg.bigendian")) {
			if (r_str_eq (arch, "x86")) {
				target->raw_arch = "x86_64";
			} else if (r_str_eq (arch, "arm")) {
				target->raw_arch = "aarch64";
			}
		}
		if (!target->raw_arch || (map && map->itv.addr < map->delta)) {
			vd_error ("Raw input requires a flat, little-endian x86-64 or ARM64 mapping");
			return false;
		}
		target->raw_base = map? map->itv.addr - map->delta: 0;
	}
	target->desc = desc;
	target->size = (int)size;
	target->file_offset = file_offset;
	target->address = address;
	target->slide = raw? 0: (ut64)obj->baddr_shift;
	target->raw = raw;
	target->physical = !raw && !core->io->va;
	target->function_entry = fcn != NULL;
	// Give discovery the other known entries as well, so it can stop at them
	// when recovering this function and reuse the graph at the next seek.
	const int count = r_list_length (core->anal->fcns);
	if (count > 0) {
		target->entries = R_NEWS (uint64_t, count);
		if (!target->entries) {
			vd_error ("Could not allocate function entry hints");
			return false;
		}
		RListIter *it;
		RAnalFunction *hint;
		r_list_foreach (core->anal->fcns, it, hint) {
			RIOMap *hint_map = core->io->va? r_io_map_get_at (core->io, hint->addr): NULL;
			if ((!hint_map && desc == core->io->desc) || (hint_map && hint_map->fd == desc->fd)) {
				target->entries[target->entry_count++] = hint->addr;
			}
		}
	}
	return true;
}

static bool vd_read_checked(const VdTarget *target, uint8_t *bytes, const uint8_t *expected) {
	RIODesc *desc = target->desc;
	const ut64 original = r_io_desc_seek (desc, 0, R_IO_SEEK_CUR);
	ut8 chunk[64 * 1024];
	int offset = 0;
	while (offset < target->size) {
		const int len = R_MIN (target->size - offset, expected? (int)sizeof (chunk): 1024 * 1024);
		ut8 *out = expected? chunk: bytes + offset;
		const int n = r_io_desc_read_at (desc, target->file_offset + offset, out, len);
		if (n <= 0 || n > len || (expected && memcmp (out, expected + offset, n))) {
			break;
		}
		offset += n;
	}
	if (original != UT64_MAX) {
		r_io_desc_seek (desc, original, R_IO_SEEK_SET);
	}
	return offset == target->size;
}

bool vd_read(const VdTarget *target, uint8_t *bytes) {
	return vd_read_checked (target, bytes, NULL);
}

bool vd_matches(const VdTarget *target, const uint8_t *bytes) {
	return vd_read_checked (target, NULL, bytes);
}

void vd_error(const char *message) {
	R_LOG_ERROR ("%s", message);
}

VdCode *vd_code_new(const char *text) {
	return r_codemeta_new (text);
}

void vd_code_add_offset(VdCode *code, int start, int end, uint64_t address) {
	RCodeMetaItem item = {
		.start = start,
		.end = end,
		.type = R_CODEMETA_TYPE_OFFSET,
		.offset.offset = address,
	};
	r_codemeta_add_item (code, &item);
}

static char *vd_format(RCore *core, RCodeMeta *code, char mode) {
	switch (mode) {
	case 'j':
		return r_codemeta_print_json (code);
	case '*':
		return r_codemeta_print_comment_cmds (code);
	default:
		break;
	}
	char *colored = NULL;
	if (r_config_get_i (core->config, "scr.color") > 0) {
		RConsCodeColors colors = r_cons_codecolors (core->cons);
		colored = r_print_code_tocolor (code->code, &colors);
	}
	if (mode == 'a' || mode == '=' || mode == 'o') {
		// Compute offsets against the original text before adding ANSI escapes.
		RVecCodeMetaOffset *offsets = r_codemeta_line_offsets (code);
		RCodeMeta display = *code;
		if (colored) {
			display.code = colored;
		}
		char *output = mode == 'o'
			? r_codemeta_print2 (&display, offsets, core->anal)
			: r_codemeta_print_disasm (&display, offsets, core->anal);
		RVecCodeMetaOffset_free (offsets);
		free (colored);
		return output;
	}
	return colored? colored: strdup (code->code);
}

static bool vd_call(RCorePluginSession *session, const char *input) {
	RCore *core = session->core;
	if (!strcmp (input, "pd:?")) {
		r_cons_cmd_help_match (core->cons, vd_help, "pd:vd", 0, false);
		return false;
	}
	if (!r_str_startswith (input, "pd:vd")) {
		return false;
	}
	const char *suffix = r_str_trim_head_ro (input + strlen ("pd:vd"));
	if (!strcmp (suffix, "?")) {
		r_cons_cmd_help (core->cons, vd_help);
		return true;
	}
	r_core_return_code (core, 0);
	if (*suffix && (suffix[1] || !strchr ("ajo*=", *suffix))) {
		vd_error ("Unknown subcommand. Use pd:vd?");
		r_core_return_code (core, 1);
		return true;
	}
	VdTarget target = {0};
	RCodeMeta *code = vd_target (core, &target)? vd_render (session->data, &target): NULL;
	free (target.entries);
	if (!code) {
		r_core_return_code (core, 1);
		return true;
	}
	char *output = vd_format (core, code, *suffix);
	if (!output) {
		vd_error ("Could not format decompiled code");
		r_core_return_code (core, 1);
	} else if (*suffix == 'j') {
		r_cons_println (core->cons, output);
	} else {
		r_cons_print (core->cons, output);
	}
	free (output);
	r_codemeta_free (code);
	return true;
}

static bool vd_init(RCorePluginSession *session) {
	session->data = decomp_r2_cache_new ();
	return session->data != NULL;
}

static bool vd_fini(RCorePluginSession *session) {
	decomp_r2_cache_free (session->data);
	return true;
}

static RCorePlugin vd_plugin = {
	.meta = {
		.name = "decomp",
		.desc = "V decompiler for x86-64 and ARM64",
		.license = "MIT",
	},
	.init = vd_init,
	.fini = vd_fini,
	.call = vd_call,
};

R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_CORE,
	.data = &vd_plugin,
	.version = R2_VERSION,
	.pkgname = "r2decomp",
	.abiversion = R2_ABIVERSION,
};
