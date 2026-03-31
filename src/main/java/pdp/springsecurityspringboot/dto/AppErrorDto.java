package pdp.springsecurityspringboot.dto;

import lombok.Getter;

import java.time.Clock;
import java.time.LocalDateTime;
import java.time.ZoneId;

@Getter
public class AppErrorDto {
    private String errorPath;
    private Integer errorCode;
    private String errorMessage;
    private LocalDateTime timestamp;

    public AppErrorDto(String errorPath, Integer errorCode, String errorMessage) {
        this.errorPath = errorPath;
        this.errorCode = errorCode;
        this.errorMessage = errorMessage;
        this.timestamp = LocalDateTime.now(Clock.system(ZoneId.of("Asia/Seoul")));
    }
}
