// vtest vflags: -ownership
module pipeline

import image

fn test_arm64_container_library_abi_does_not_use_x64_record_layouts() {
	windows := image.Image{ arch: .aarch64, format: .pe, abi: .windows_arm64 }
	linux := image.Image{ arch: .aarch64, format: .elf, abi: .aapcs64 }
	darwin := image.Image{ arch: .aarch64, format: .macho, abi: .darwin_arm64 }
	x64 := image.Image{ arch: .x86_64, format: .pe, abi: .win64 }
	assert image_library_abi(&windows) == .windows_arm64
	assert image_library_abi(&linux) == .aapcs64
	assert image_library_abi(&darwin) == .darwin_arm64
	assert image_library_abi(&x64) == .win64
	assert image_abi(&windows) == .windows_arm64
	assert image_abi(&linux) == .aapcs64
	assert image_abi(&darwin) == .darwin_arm64
	assert image_abi(&x64) == .win64
}
