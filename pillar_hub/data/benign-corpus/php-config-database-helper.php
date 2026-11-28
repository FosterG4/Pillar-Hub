<?php
/**
 * A small database helper used by the internal reporting pages.
 */

declare( strict_types = 1 );

namespace Contoso\Reporting;

use PDO;
use PDOException;

final class Database {

	private PDO $pdo;

	public function __construct( string $dsn, string $user, string $password ) {
		$this->pdo = new PDO(
			$dsn,
			$user,
			$password,
			array(
				PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
				PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
			)
		);
	}

	/**
	 * Fetch one row by id using a prepared statement.
	 *
	 * @return array<string, mixed>|null
	 */
	public function findOrder( int $orderId ): ?array {
		$statement = $this->pdo->prepare( 'SELECT * FROM orders WHERE id = :id LIMIT 1' );
		$statement->execute( array( ':id' => $orderId ) );
		$row = $statement->fetch();
		return $row === false ? null : $row;
	}

	public function countOpenOrders(): int {
		$statement = $this->pdo->query( "SELECT COUNT(*) FROM orders WHERE status = 'open'" );
		if ( $statement === false ) {
			throw new PDOException( 'count query failed' );
		}
		return (int) $statement->fetchColumn();
	}
}
