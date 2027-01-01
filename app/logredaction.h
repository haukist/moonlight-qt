#pragma once

#include <QRegularExpression>
#include <QString>

namespace LogRedaction {

inline void redactSensitiveData(QString& message)
{
    static const QRegularExpression k_SensitiveQueryParamRegex(
        QStringLiteral("(^|[?&\\s])(rikey|rikeyid|salt|clientcert|clientchallenge|"
                       "serverchallengeresp|clientpairingsecret)=([^&\\s\"'<>]*)"),
        QRegularExpression::CaseInsensitiveOption);

    message.replace(k_SensitiveQueryParamRegex, QStringLiteral("\\1\\2=REDACTED"));
}

inline QString redacted(QString message)
{
    redactSensitiveData(message);
    return message;
}

} // namespace LogRedaction
