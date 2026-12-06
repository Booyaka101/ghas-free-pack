<?php
// Intentionally broken PHP fixture for ghas-free-pack acceptance tests.
declare(strict_types=1);

function add(int $a, int $b): int
{
    return $a + $b;
}

// Wrong argument types
echo add('not', 'numbers');

// Undefined variable
echo $neverDefined;

// Call to an undefined function
totallyUnknownFunction(42);

// Security taint vulnerabilities (Psalm taint analysis)
echo $_GET['name'];

$conn = mysqli_connect('localhost', 'user', 'pass', 'app');
if ($conn) {
    mysqli_query($conn, 'SELECT * FROM users WHERE id = ' . $_GET['id']);
}

shell_exec('ls ' . $_GET['dir']);
