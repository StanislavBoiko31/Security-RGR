<?php

if( isset( $_POST[ 'Submit' ]  ) ) {
	// Get input
	$target = $_REQUEST[ 'ip' ];

	// БЕЗПЕЧНО (CWE-78): звуження вхідних даних до припустимого формату IPv4/IPv6
	// (перелік дозволеного) та передавання значення оболонці лише через
	// escapeshellarg, тож метасимволи (; | & $ ...) не змінюють структуру команди.
	if( filter_var( $target, FILTER_VALIDATE_IP ) === false ) {
		$html .= "<pre>Некоректна IP-адреса.</pre>";
	}
	else {
		$safe = escapeshellarg( $target );
		// Determine OS and execute the ping command.
		if( stristr( php_uname( 's' ), 'Windows NT' ) ) {
			// Windows
			$cmd = shell_exec( 'ping -n 4 ' . $safe );
		}
		else {
			// *nix
			$cmd = shell_exec( 'ping -c 4 -w 5 ' . $safe );
		}

		// БЕЗПЕЧНО (CWE-79): кодування виводу перед вставленням у HTML.
		$html .= "<pre>" . htmlspecialchars( (string) $cmd, ENT_QUOTES, 'UTF-8' ) . "</pre>";
	}
}

?>
