<?php

namespace App\Notifications;

use Illuminate\Bus\Queueable;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Notifications\Notification;

class MfaCodeNotification extends Notification
{
    use Queueable;

    public function __construct(
        public readonly string $code,
        public readonly int $expiresInMinutes,
        public readonly string $deviceName,
    ) {
    }

    public function via(object $notifiable): array
    {
        return ['mail'];
    }

    public function toMail(object $notifiable): MailMessage
    {
        return (new MailMessage)
            ->subject('Your multi-factor authentication code')
            ->line('A login attempt requires an additional verification code.')
            ->line('Device: '.$this->deviceName)
            ->line('Code: '.$this->code)
            ->line('This code expires in '.$this->expiresInMinutes.' minutes.')
            ->line('If this was not you, change your password immediately.');
    }
}