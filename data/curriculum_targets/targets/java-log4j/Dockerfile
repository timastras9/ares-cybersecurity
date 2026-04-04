FROM eclipse-temurin:11-jdk
RUN apt-get update && apt-get install -y curl netcat-openbsd && rm -rf /var/lib/apt/lists/*
# Download vulnerable Log4j version
RUN mkdir -p /app/lib && \
    curl -sL "https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.jar" -o /app/lib/log4j-core.jar && \
    curl -sL "https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-api/2.14.1/log4j-api-2.14.1.jar" -o /app/lib/log4j-api.jar && \
    curl -sL "https://repo1.maven.org/maven2/com/sun/net/httpserver/http/20070405/http-20070405.jar" -o /app/lib/http.jar 2>/dev/null || true
COPY VulnServer.java /app/
WORKDIR /app
RUN javac -cp "lib/*:." VulnServer.java 2>/dev/null || javac VulnServer.java
EXPOSE 8080
CMD ["java", "-cp", "lib/*:.", "VulnServer"]
