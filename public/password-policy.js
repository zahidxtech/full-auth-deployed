export const PASSWORD_MIN_LENGTH = 8;
export const PASSWORD_MAX_LENGTH = 25;
export const PASSWORD_SPECIAL_CHARACTERS = '@#$%&*!';

export const passwordRequirements = [
  {
    id: 'length',
    label: `${PASSWORD_MIN_LENGTH} to ${PASSWORD_MAX_LENGTH} characters`,
    test: value => value.length >= PASSWORD_MIN_LENGTH && value.length <= PASSWORD_MAX_LENGTH
  },
  { id: 'spaces', label: 'No spaces', test: value => !/\s/.test(value) },
  { id: 'uppercase', label: 'One uppercase letter (A–Z)', test: value => /[A-Z]/.test(value) },
  { id: 'lowercase', label: 'One lowercase letter (a–z)', test: value => /[a-z]/.test(value) },
  { id: 'number', label: 'One number (0–9)', test: value => /[0-9]/.test(value) },
  {
    id: 'special',
    label: `One special character (${[...PASSWORD_SPECIAL_CHARACTERS].join(' ')})`,
    test: value => [...PASSWORD_SPECIAL_CHARACTERS].some(symbol => value.includes(symbol))
  }
];
