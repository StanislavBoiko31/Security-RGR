<?php

if( isset( $_REQUEST[ 'Submit' ] ) ) {
	// Get input
	$id = $_REQUEST[ 'id' ];

	switch ($_DVWA['SQLI_DB']) {
		case MYSQL:
			// БЕЗПЕЧНО (CWE-89): розділення коду й даних — параметризований запит.
			// Значення id передається драйверу окремо від тексту SQL, тому ніколи
			// не інтерпретується як частина команди. Додатково id зводиться до цілого.
			$stmt = mysqli_prepare( $GLOBALS["___mysqli_ston"],
				"SELECT first_name, last_name FROM users WHERE user_id = ?" );
			mysqli_stmt_bind_param( $stmt, "i", $id );
			mysqli_stmt_execute( $stmt );
			$result = mysqli_stmt_get_result( $stmt );

			// Get results
			while( $row = mysqli_fetch_assoc( $result ) ) {
				// Get values
				$first = $row["first_name"];
				$last  = $row["last_name"];

				// БЕЗПЕЧНО (CWE-79): контекстне кодування виводу перед HTML.
				$safe_id    = htmlspecialchars( $id, ENT_QUOTES, 'UTF-8' );
				$safe_first = htmlspecialchars( $first, ENT_QUOTES, 'UTF-8' );
				$safe_last  = htmlspecialchars( $last, ENT_QUOTES, 'UTF-8' );
				$html .= "<pre>ID: {$safe_id}<br />First name: {$safe_first}<br />Surname: {$safe_last}</pre>";
			}

			mysqli_stmt_close( $stmt );
			mysqli_close($GLOBALS["___mysqli_ston"]);
			break;
		case SQLITE:
			global $sqlite_db_connection;

			#$sqlite_db_connection = new SQLite3($_DVWA['SQLITE_DB']);
			#$sqlite_db_connection->enableExceptions(true);

			// БЕЗПЕЧНО (CWE-89): підготовлений вираз SQLite3 замість конкатенації.
			try {
				$stmt = $sqlite_db_connection->prepare(
					"SELECT first_name, last_name FROM users WHERE user_id = :id" );
				$stmt->bindValue( ':id', $id, SQLITE3_INTEGER );
				$results = $stmt->execute();
			} catch (Exception $e) {
				echo 'Caught exception: ' . $e->getMessage();
				exit();
			}

			if ($results) {
				while ($row = $results->fetchArray()) {
					// Get values
					$first = $row["first_name"];
					$last  = $row["last_name"];

					// БЕЗПЕЧНО (CWE-79): кодування виводу перед HTML.
					$safe_id    = htmlspecialchars( $id, ENT_QUOTES, 'UTF-8' );
					$safe_first = htmlspecialchars( $first, ENT_QUOTES, 'UTF-8' );
					$safe_last  = htmlspecialchars( $last, ENT_QUOTES, 'UTF-8' );
					$html .= "<pre>ID: {$safe_id}<br />First name: {$safe_first}<br />Surname: {$safe_last}</pre>";
				}
			} else {
				echo "Error in fetch ".$sqlite_db->lastErrorMsg();
			}
			break;
	} 
}

?>
