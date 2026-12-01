module main

struct TranslationModel {
	id    string
	label string
}

fn (provider TranslationProvider) translation_models() []TranslationModel {
	// The first model is the default for each provider.
	return match provider {
		.codex {
			[
				TranslationModel{'gpt-6.1-terra', 'Terra'},
				TranslationModel{'gpt-6.2-sol', 'Sol'},
				TranslationModel{'gpt-6-luna', 'Luna'},
				TranslationModel{'gpt-6.2-astra', 'Astra'},
			]
		}
		.claude {
			[
				TranslationModel{'sonnet', 'Sonnet'},
				TranslationModel{'opus', 'Opus'},
				TranslationModel{'haiku', 'Haiku'},
				TranslationModel{'fable', 'Fable'},
			]
		}
	}
}
