// SPDX-License-Identifier: MIT
module pipeline

import image
import ir
import libdata

fn image_abi(img &image.Image) ir.Abi {
	if img.arch == .aarch64 {
		return match img.abi {
			.windows_arm64 { .windows_arm64 }
			.darwin_arm64 { .darwin_arm64 }
			else { .aapcs64 }
		}
	}
	return if img.abi == .win64 { ir.Abi.win64 } else { ir.Abi.sysv }
}

fn image_library_abi(img &image.Image) libdata.Abi {
	if img.abi in [.win64, .windows_arm64] {
		return if img.arch == .aarch64 { .windows_arm64 } else { .win64 }
	}
	if img.abi == .darwin_arm64 { return .darwin_arm64 }
	if img.arch == .aarch64 { return .aapcs64 }
	return .sysv_amd64
}
