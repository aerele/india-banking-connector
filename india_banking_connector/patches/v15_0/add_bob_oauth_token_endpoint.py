import frappe


TOKEN_URL = "https://api.bankofbaroda.co.in/auth/oauth/v3/token"


def execute():
	connectors = frappe.get_all(
		"Bank of Baroda Connector",
		filters={"base_url": ["is", "set"]},
		pluck="name",
	)

	for connector_name in connectors:
		doc = frappe.get_doc("Bank of Baroda Connector", connector_name)
		if not doc.api_endpoints:
			continue

		token_endpoint = next(
			(row for row in doc.api_endpoints if row.action == "oauth_token"), None
		)
		if token_endpoint and token_endpoint.url:
			continue

		if token_endpoint:
			token_endpoint.url = TOKEN_URL
		else:
			doc.append("api_endpoints", {"action": "oauth_token", "url": TOKEN_URL})
		doc.save()
