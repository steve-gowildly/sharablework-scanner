import type { SensitivityTag } from './types.ts';

const RULES: { tag: SensitivityTag; pattern: RegExp }[] = [
	{
		tag: 'credential',
		pattern:
			/(^|_)(password|passwd|pwd|secret|token|api_key|apikey|private_key|access_key|refresh_token|auth_token|session_token|otp|pin|salt|hash|recovery_code|webhook_secret)($|_)/i,
	},
	{
		tag: 'financial',
		pattern:
			/(^|_)(credit_card|card_number|cvv|cvc|iban|routing_number|account_number|bank_account|stripe_customer|stripe_id|salary|compensation|wage|income|tax_id|ein|tin|billing_address|invoice_amount|net_worth)($|_)/i,
	},
	{
		tag: 'health',
		pattern:
			/(^|_)(diagnosis|medical|medication|prescription|patient|hipaa|blood_type|allergy|allergies|symptom|treatment|insurance_id|health_record|mental_health)($|_)/i,
	},
	{
		tag: 'pii',
		pattern:
			/(^|_)(email|e_mail|phone|mobile|telephone|ssn|social_security|dob|date_of_birth|birth_date|birthdate|first_name|last_name|full_name|legal_name|home_address|street_address|mailing_address|address|postal_code|zip_code|passport|drivers_license|national_id|ip_address|citizenship|gender|ethnicity)($|_)/i,
	},
];

/** Classifies a column or field name into Sharable's sensitivity tags (pii, financial, health, credential). */
export function classifyFieldSensitivity(name: string): SensitivityTag[] {
	const normalized = name.replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/[-\s]+/g, '_');
	const tags: SensitivityTag[] = [];
	for (const rule of RULES) {
		if (rule.pattern.test(normalized)) tags.push(rule.tag);
	}
	return tags;
}

/** Returns true when a table name strongly suggests sensitive user/business records. */
export function isSensitiveTableName(tableName: string): boolean {
	return /(user|profile|customer|client|lead|contact|employee|member|patient|order|payment|invoice|billing|transaction|account|subscription|message|ticket|audit|secret|key|credential|token)/i.test(
		tableName,
	);
}
