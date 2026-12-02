// vtest vflags: -ownership
module lift

import discover
import image
import ir

fn test_firmware_arm64_abi_reaches_function_and_outgoing_calls() {
	// BLR x8; RET, independent of an executable container's format metadata.
	bytes := [u8(0x00), 0x01, 0x3f, 0xd6, 0xc0, 0x03, 0x5f, 0xd6]
	for abi in [ir.Abi.aapcs64, .darwin_arm64, .windows_arm64] {
		img := image.parse_with_options(bytes.clone(), &image.LoadOptions{ loader: 'raw', arch: 'aarch64', abi: abi.str(), base: 0x1000 })!
		p := discover.discover(&img, &discover.Options{ gap_scan: false, pointer_scan: false })!
		assert p.functions.len == 1
		f := function(&img, &p, &p.functions[0])!
		assert f.abi == abi && f.calls.len == 1
		assert f.calls[0].effective_abi(f.abi) == abi
		assert f.calls[0].arg_regs == ir.call_input_registers(abi)
	}
}

fn test_raw_firmware_zero_entry_is_discovered_and_lifted_on_both_targets() {
	for arm in [false, true] {
		data := if arm {
			[u8(0x40), 0x05, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6]
		} else {
			[u8(0xb8), 0x2a, 0, 0, 0, 0xc3]
		}
		img := image.parse_with_options(data, &image.LoadOptions{
			loader: 'raw'
			arch:   if arm {
				'aarch64'
			} else {
				'x86_64'
			}
			entry:  u64(0)
		})!
		p := discover.discover(&img, &discover.Options{ gap_scan: false, pointer_scan: false })!
		assert p.functions.len == 1 && p.functions[0].address == 0
		f := function(&img, &p, &p.functions[0])!
		registers := []u64{len: ir.register_count}
		result := ir.evaluate(&f, &registers, &map[u64]u8{}, 200)!
		assert result.return_value == 42
	}
}
