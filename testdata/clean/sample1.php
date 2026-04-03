<?php
// A clean PHP file with no malicious code
class HelloWorld {
    public function greet($name) {
        return "Hello, " . htmlspecialchars($name);
    }
}

$app = new HelloWorld();
echo $app->greet("World");
