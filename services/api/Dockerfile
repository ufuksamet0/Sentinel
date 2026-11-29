FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . ./
RUN go build -o /out/sentinel .

FROM gcr.io/distroless/static:nonroot
COPY --from=build /out/sentinel /sentinel
EXPOSE 8090
USER nonroot
ENTRYPOINT ["/sentinel"]
