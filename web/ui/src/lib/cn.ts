// Tiny class-name composer. Drop-in replacement for the `[a, b].join(' ')`
// pattern that was used throughout the codebase; safer (filters out falsy
// values, dedupes whitespace) and trivially small (`clsx` is ~250 bytes).
import clsx, { type ClassValue } from 'clsx'

export function cn(...inputs: ClassValue[]): string {
  return clsx(inputs)
}
