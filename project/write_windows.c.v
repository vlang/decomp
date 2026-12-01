// SPDX-License-Identifier: MIT
module project

#include <windows.h>

fn C.MoveFileExW(&u16, &u16, u32) int
fn C.GetLastError() u32

fn replace_project_file(from &string, to &string) ! {
	if C.MoveFileExW(from.to_wide(), to.to_wide(), u32(C.MOVEFILE_REPLACE_EXISTING)) == 0 {
		return error_with_code('could not replace project file ${*to}', int(C.GetLastError()))
	}
}
