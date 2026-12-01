// SPDX-License-Identifier: MIT
module project

import os

fn replace_project_file(from &string, to &string) ! {
	os.rename(*from, *to)!
}
