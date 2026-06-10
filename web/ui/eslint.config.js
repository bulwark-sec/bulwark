import js from '@eslint/js'
import globals from 'globals'
import reactHooks from 'eslint-plugin-react-hooks'
import reactRefresh from 'eslint-plugin-react-refresh'
import tseslint from 'typescript-eslint'
import { defineConfig, globalIgnores } from 'eslint/config'

export default defineConfig([
  globalIgnores(['dist']),
  {
    files: ['**/*.{ts,tsx}'],
    extends: [
      js.configs.recommended,
      tseslint.configs.recommended,
      reactHooks.configs.flat.recommended,
      reactRefresh.configs.vite,
    ],
    languageOptions: {
      globals: globals.browser,
    },
    rules: {
      // `set-state-in-effect` is the React-Compiler-aligned lint that
      // ships as an error in eslint-plugin-react-hooks v7's recommended
      // preset. On this pre-compiler codebase every hit is a legitimate
      // "sync state from an external/async source" effect (importing
      // findings into the board, resetting the palette on open, queueing
      // a pulse animation). The rule has no clean rewrite for those, so
      // it's off until we adopt the React Compiler. `refs` and `use-memo`
      // stay on — their few hits are real and fixed.
      'react-hooks/set-state-in-effect': 'off',
    },
  },
])
