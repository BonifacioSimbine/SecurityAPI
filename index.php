<?php

require __DIR__ . '/vendor/autoload.php';

use Dotenv\Dotenv;
use PHPMailer\PHPMailer\PHPMailer;
use PHPMailer\PHPMailer\Exception;

Dotenv::createImmutable(__DIR__)->safeLoad();

function envValue(string $key, ?string $default = null): ?string
{
    $value = $_ENV[$key] ?? $_SERVER[$key] ?? getenv($key);

    if ($value === false || $value === null || $value === '') {
        return $default;
    }

    return $value;
}

$email = new PHPMailer(true);

try {
    $email->CharSet = 'UTF-8';
    $email->Encoding = 'base64';

    $email->isSMTP();
    $email->Host = envValue('MAIL_HOST', 'smtp.gmail.com');
    $email->SMTPAuth = true;
    $email->Username = (string) envValue('MAIL_USERNAME');
    $email->Password = (string) envValue('MAIL_PASSWORD');
    $email->SMTPSecure = envValue('MAIL_SCHEME', 'tls') === 'ssl'
        ? PHPMailer::ENCRYPTION_SMTPS
        : PHPMailer::ENCRYPTION_STARTTLS;
    $email->Port = (int) envValue('MAIL_PORT', '587');

    $fromAddress = (string) envValue('MAIL_FROM_ADDRESS', $email->Username);
    $fromName = (string) envValue('MAIL_FROM_NAME', 'Laravel Securityy');
    $toAddress = (string) envValue('MAIL_TO_ADDRESS', $fromAddress);
    $toName = (string) envValue('MAIL_TO_NAME', $fromName);

    if ($email->Host === '' || $email->Username === '' || $email->Password === '') {
        throw new Exception('SMTP variables are missing in .env.');
    }

    $email->setFrom($fromAddress, $fromName);
    $email->addAddress($toAddress, $toName);

    $email->isHTML(true);
    $email->Subject = 'SMTP configured successfully';
    $email->Body = '<h1>SMTP working</h1><p>This test email was sent using PHPMailer with environment-based configuration.</p>';
    $email->AltBody = 'SMTP working. This test email was sent using PHPMailer with environment-based configuration.';

    $email->send();

    echo 'Email sent successfully.';

} catch (Exception $e) {
    echo "Message could not be sent. Mailer Error: {$email->ErrorInfo}";
}

?>