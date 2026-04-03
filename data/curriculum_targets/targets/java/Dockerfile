FROM openjdk:11-jdk-slim
RUN apt-get update && apt-get install -y python3 curl && rm -rf /var/lib/apt/lists/*
COPY VulnApp.java /app/VulnApp.java
WORKDIR /app
RUN javac VulnApp.java
EXPOSE 8080
CMD ["java", "VulnApp"]
