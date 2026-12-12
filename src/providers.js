/**
 * Known mailbox providers, detected from MX hosts. Used to give exact fixes
 * ("add include:_spf.google.com") instead of generic ones.
 */
export const PROVIDERS = [
  {
    name: 'Google Workspace',
    mx: /(^|\.)(google\.com|googlemail\.com)\.?$/i,
    spfInclude: 'include:_spf.google.com',
    spfMatch: /(include:|redirect=)_spf\.google\.com/i,
    dkimSelectors: ['google'],
    dkimHelp: 'Google Admin console → Apps → Google Workspace → Gmail → Authenticate email',
  },
  {
    name: 'Microsoft 365',
    mx: /\.mail\.protection\.outlook\.com\.?$/i,
    spfInclude: 'include:spf.protection.outlook.com',
    spfMatch: /(include:|redirect=)spf\.protection\.outlook\.com/i,
    dkimSelectors: ['selector1', 'selector2'],
    dkimHelp: 'Microsoft Defender portal → Email authentication settings → DKIM',
  },
  {
    name: 'Zoho Mail',
    mx: /(^|\.)zoho(mail)?\.(com|in|eu|com\.au|jp|ca)\.?$/i,
    spfInclude: 'include:zoho.com (use zoho.in / zoho.eu etc. if your account is in that data centre)',
    spfMatch: /(include:|redirect=)(\S*\.)?zoho(mail)?\./i,
    dkimSelectors: ['zmail', 'zoho', 'default'],
    dkimHelp: 'Zoho Mail Admin Console → Domains → Email Configuration → DKIM',
  },
];

export function detectProvider(mxHosts) {
  for (const provider of PROVIDERS) {
    if (mxHosts.some((host) => provider.mx.test(host))) return provider;
  }
  return null;
}
