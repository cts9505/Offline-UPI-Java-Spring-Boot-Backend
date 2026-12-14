FROM maven:3.9.9-eclipse-temurin-17 AS build
WORKDIR /build
COPY pom.xml .
COPY src ./src
RUN mvn -B package

FROM eclipse-temurin:17-jre
WORKDIR /app
COPY --from=build /build/target/upimesh-backend-1.0.0.jar /app/app.jar
ENV UPIMESH_DATA_DIR=/var/data
RUN useradd --system --uid 10001 appuser \
	&& mkdir -p /home/appuser /var/data \
	&& chown -R 10001:10001 /home/appuser /var/data
USER 10001
EXPOSE 10000
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "-jar", "/app/app.jar"]