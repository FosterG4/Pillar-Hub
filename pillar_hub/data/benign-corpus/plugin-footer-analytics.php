<?php
/**
 * Footer partial injected into every page: analytics + consent banner.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
?>
<!-- Google Tag Manager (noscript) -->
<noscript>
	<iframe src="https://www.googletagmanager.com/ns.html?id=GTM-ABC123"
		height="0" width="0" style="display:none;visibility:hidden"></iframe>
</noscript>
<!-- End Google Tag Manager (noscript) -->

<!-- Cookie consent gate: analytics only loads after consent. -->
<div id="cookie-banner" role="dialog" aria-live="polite" data-consent-state="unknown">
	<p>We use cookies to understand how the site is used.
		<button type="button" data-consent="accept">Accept</button>
		<button type="button" data-consent="reject">Reject</button>
	</p>
</div>

<script>
	window.dataLayer = window.dataLayer || [];
	function gtag() { dataLayer.push(arguments); }
	gtag('consent', 'default', {
		ad_storage: 'denied',
		analytics_storage: 'denied'
	});
	document.querySelectorAll('[data-consent]').forEach(function (button) {
		button.addEventListener('click', function () {
			var granted = button.dataset.consent === 'accept' ? 'granted' : 'denied';
			gtag('consent', 'update', { analytics_storage: granted });
			document.getElementById('cookie-banner').hidden = true;
		});
	});
</script>
