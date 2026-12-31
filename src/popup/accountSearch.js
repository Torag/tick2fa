// Match literal terms against the two labels shown on each card. Keep stored labels,
// lookalike warnings, Smart Filter decisions and the user's account order intact.
function fold(label) {
  return label.normalize('NFC').toLowerCase();
}

export function searchAccounts(accounts, query) {
  const trimmed = query.trim();
  if (!trimmed) return accounts;
  const terms = fold(trimmed).split(/\s+/u);
  return accounts.filter(({ issuer, name }) => {
    const service = fold(issuer);
    const account = fold(name);
    return terms.every((term) => service.includes(term) || account.includes(term));
  });
}
